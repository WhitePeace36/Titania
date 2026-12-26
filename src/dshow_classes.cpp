/*
 * DirectShow / WMP / DirectShow-devenum / KS Proxy / strmdll COM classes & exports (Topic 483).
 *
 * Implements and registers all 44 DirectShow/WMP/devenum COM classes across:
 *   amstream (5), devenum (10), quartz (12), qcap (8), qasf (2), qdvd (2),
 *   qedit (2), l3codecx.ax (1), vidreszr (1), wmp (1)
 * plus DllGetClassObject / DllCanUnloadNow / DllRegisterServer / DllUnregisterServer for each
 * new DLL, and the ksproxy.ax (6) and strmdll (5) exports.
 *
 * All COM interfaces and implementation classes live in external-linkage namespace `tt_dshow_ext`
 * (never an anonymous namespace, avoiding GCC IPA devirtualization across COM boundaries).
 */
#include "dshow.h"
#include "mf_ffmpeg.h"
#include "util/ascii.h"
#include "util/asf_bitrate.h"
#include "util/call_refs.h"
#include "util/dib.h"
#include "util/disp_table.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/locked_copy.h"
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/mpeg_audio.h"
#include "util/reg_list.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/v4l2_cam.h"
#include "fingerprint.h"
#include "com_moniker.h"
#include "wasapi_com.h"
#include "oaidl.h"
#include <atomic>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <cwchar>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <stdio.h>
#include <unordered_set>

extern bool tt_process_only_exiter(void);   /* process_thread.cpp */

namespace tt_dshow_ext {

template <typename T>
static inline HRESULT locked_poke_field(pthread_mutex_t &mu, const T &field, T *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    T v = tt::locked_copy(mu, field);
    return tt_poke_copy(out, &v, sizeof(v)) ? S_OK : E_POINTER;
}

/* ================================================================== Common HRESULTs & constants */

constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
constexpr HRESULT E_HANDLE_                  = (HRESULT)0x80070006;
constexpr HRESULT E_PROP_ID_UNSUPPORTED_     = (HRESULT)0x80070490;
constexpr HRESULT DMO_E_INVALIDSTREAMINDEX_  = (HRESULT)0x80040201;
constexpr HRESULT DMO_E_INVALIDTYPE_         = (HRESULT)0x80040202;
constexpr HRESULT DMO_E_TYPE_NOT_SET_        = (HRESULT)0x80040203;
constexpr HRESULT DMO_E_NOTACCEPTING_        = (HRESULT)0x80040204;
constexpr HRESULT DMO_E_NO_MORE_ITEMS_       = (HRESULT)0x80040206;
constexpr HRESULT MS_S_PENDING_              = (HRESULT)0x00040001;
constexpr HRESULT MS_S_NOUPDATE_             = (HRESULT)0x00040002;
constexpr HRESULT MS_S_ENDOFSTREAM_          = (HRESULT)0x00040003;
constexpr HRESULT MS_E_PURPOSEID_            = (HRESULT)0x80040402;
constexpr HRESULT MS_E_NOSTREAM_             = (HRESULT)0x80040403;
constexpr HRESULT MS_E_NOSEEKING_            = (HRESULT)0x80040404;
constexpr HRESULT MS_E_BUSY_                 = (HRESULT)0x80040406;
constexpr HRESULT MS_E_NOTINIT_              = (HRESULT)0x80040407;
constexpr HRESULT MS_E_INVALIDSTREAMTYPE_    = (HRESULT)0x80040409;
constexpr HRESULT MS_E_NOTRUNNING_           = (HRESULT)0x8004040A;
constexpr HRESULT VFW_E_DVD_INVALIDDOMAIN_   = (HRESULT)0x80040277;
constexpr HRESULT VFW_E_DVD_NO_BUTTON_       = (HRESULT)0x80040278;
constexpr HRESULT VFW_E_DVD_RENDERFAIL_      = (HRESULT)0x8004027A;
constexpr HRESULT MK_E_SYNTAX_               = (HRESULT)0x800401E4;
constexpr HRESULT MK_E_NOSTORAGE_            = (HRESULT)0x800401ED;
constexpr HRESULT STG_E_FILENOTFOUND_        = (HRESULT)0x80030002;
constexpr HRESULT OLE_E_NOTRUNNING_          = (HRESULT)0x80040005;
constexpr HRESULT DV_E_DVASPECT_             = (HRESULT)0x8004006B;
constexpr HRESULT CONNECT_E_NOCONNECTION_    = (HRESULT)0x80040200;
constexpr HRESULT CONNECT_E_CANNOTCONNECT_   = (HRESULT)0x80040202;
constexpr HRESULT CONNECT_E_ADVISELIMIT_     = (HRESULT)0x80040201;
constexpr HRESULT NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_ = (HRESULT)0x000D1105;

inline constexpr HRESULT hr_from_win32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

/* ================================================================== CLSIDs (all 44) */

/* amstream (5) */
TT_GUID(CLSID_AMAudioData,            0xf2468580, 0xaf8a, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(CLSID_AMAudioStream,          0x8496e040, 0xaf4c, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(CLSID_AMDirectDrawStream,     0x49c47ce4, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(CLSID_AMMultiMediaStream,     0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(CLSID_MediaStreamFilter,      0x49c47ce0, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);

/* devenum (10) */
TT_GUID(CLSID_ActiveMovieCategories,    0xda4e3da0, 0xd07d, 0x11d0, 0xbd, 0x50, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_AudioCompressorCategory,  0x33d9a761, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_AudioInputDeviceCategory, 0x33d9a762, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_AudioRendererCategory,    0xe0f158e1, 0xcb04, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_DeviceMoniker,            0x4315d437, 0x5b8c, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_LegacyAmFilterCategory,   0x083863f1, 0x70de, 0x11d0, 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_MidiRendererCategory,     0x4efe2452, 0x168a, 0x11d1, 0xbc, 0x76, 0x00, 0xc0, 0x4f, 0xb9, 0x45, 0x3b);
TT_GUID(CLSID_SystemDeviceEnum,         0x62be5d10, 0x60eb, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_VideoCompressorCategory,  0x33d9a760, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_VideoInputDeviceCategory, 0x860bb310, 0x5d01, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);

/* l3codecx.ax (1) */
TT_GUID(CLSID_MPEGLayer3Decoder,      0x38be3000, 0xdbf4, 0x11d0, 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d);

/* qasf (2) */
TT_GUID(CLSID_DMOWrapperFilter,       0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
TT_GUID(CLSID_WMAsfReader,            0x187463a0, 0x5bb7, 0x11d3, 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e);

/* qcap (8) */
TT_GUID(CLSID_AVICo,                  0xd76e2820, 0x1563, 0x11cf, 0xac, 0x98, 0x00, 0xaa, 0x00, 0x4c, 0x0f, 0xa9);
TT_GUID(CLSID_AVIMIDIRender,          0x07b65360, 0xc445, 0x11ce, 0xaf, 0xde, 0x00, 0xaa, 0x00, 0x6c, 0x14, 0xf4);
TT_GUID(CLSID_AudioRecord,            0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
TT_GUID(CLSID_AviDest,                0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
TT_GUID(CLSID_CaptureGraphBuilder,    0xbf87b6e0, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(CLSID_CaptureGraphBuilder2,   0xbf87b6e1, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(CLSID_FileWriter,             0x8596e5f0, 0x0da5, 0x11d0, 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_SmartTee,               0xcc58e280, 0x8aa1, 0x11d1, 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(CLSID_VfwCapture,             0x1b544c22, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);

/* qdvd (2) */
TT_GUID(CLSID_DVDNavigator,           0x9b8c4620, 0x2c1a, 0x11d0, 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48);
TT_GUID(CLSID_DvdGraphBuilder,        0xfcc152b7, 0xf372, 0x11d0, 0x8e, 0x00, 0x00, 0xc0, 0x4f, 0xd7, 0xc0, 0x8b);

/* qedit (2) */
TT_GUID(CLSID_AMTimeline,             0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
TT_GUID(CLSID_MediaDet,               0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);

/* quartz (12) */
TT_GUID(CLSID_ACMWrapper,             0x6a08cf80, 0x0e18, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
TT_GUID(CLSID_AVIDec,                 0xcf49d4e0, 0x1115, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_AllocPresenter,         0x99d54f63, 0x1a69, 0x41ae, 0xaa, 0x4d, 0xc9, 0x76, 0xeb, 0x3f, 0x07, 0x13);
TT_GUID(CLSID_AviSplitter,            0x1b544c20, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);
TT_GUID(CLSID_CMpegAudioCodec,        0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
TT_GUID(CLSID_CMpegVideoCodec,        0xfeb50740, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
TT_GUID(CLSID_Colour,                 0x1643e180, 0x90f5, 0x11ce, 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(CLSID_FilterMapper,           0xe436ebb2, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_FilterMapper2,          0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(CLSID_MPEG1Splitter,          0x336475d0, 0x942a, 0x11ce, 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5);
TT_GUID(CLSID_SeekingPassThru,        0x060af76c, 0x68dd, 0x11d0, 0x8f, 0xc1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(CLSID_WAVEParser,             0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);

/* vidreszr (1) */
TT_GUID(CLSID_CResizerDMO,            0x1ea1ea14, 0x48f4, 0x4054, 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05);

/* wmp (1) */
TT_GUID(CLSID_WindowsMediaPlayer,     0x6bf52a52, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);

/* ================================================================== IIDs & MSPIDs */

TT_GUID(GUID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
TT_GUID(MSPID_PrimaryVideo, 0xa35ff56a, 0x9fda, 0x11d0, 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(MSPID_PrimaryAudio, 0xa35ff56b, 0x9fda, 0x11d0, 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);

TT_GUID(IID_IPersistStream_,      0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker_,            0x0000000f, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumMoniker_,        0x00000102, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyBag_,        0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IOleObject_,          0x00000112, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* devenum */
TT_GUID(IID_ICreateDevEnum_,      0x29840822, 0x5b84, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);

/* amstream / mmstream / austream / ddstream */
TT_GUID(IID_IMultiMediaStream_,       0xb502d1bc, 0x9a57, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IMediaStream_,            0xb502d1bd, 0x9a57, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IStreamSample_,           0xb502d1be, 0x9a57, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IAMMultiMediaStream_,     0xbebe595c, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IAMMediaStream_,          0xbebe595d, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IMediaStreamFilter_,      0xbebe595e, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IDirectShowStream_,       0x7db01c96, 0xc0c3, 0x11d0, 0x8f, 0xf1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IAMMediaTypeStream_,      0xab6b4afa, 0xf6e4, 0x11d0, 0x90, 0x0d, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IAMMediaTypeSample_,      0xab6b4afb, 0xf6e4, 0x11d0, 0x90, 0x0d, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IDirectDrawMediaSampleAllocator_, 0xab6b4afc, 0xf6e4, 0x11d0, 0x90, 0x0d, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IDirectDrawMediaSample_,  0xab6b4afe, 0xf6e4, 0x11d0, 0x90, 0x0d, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IAudioMediaStream_,       0xf7537560, 0xa3be, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(IID_IAudioStreamSample_,      0x345fee00, 0xaba5, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(IID_IMemoryData_,             0x327fc560, 0xaf60, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(IID_IAudioData_,              0x54c719c0, 0xaf60, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(IID_IDirectDrawMediaStream_,  0xf4104fce, 0x9a70, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
TT_GUID(IID_IDirectDrawStreamSample_, 0xf4104fcf, 0x9a70, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);

/* quartz / qcap / qasf / qdvd / qedit / vidreszr / wmp */
TT_GUID(IID_IFilterMapper_,           0x56a868a3, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IEnumRegFilters_,         0x56a868a4, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IFilterMapper2_,          0xb79bb0b0, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_IFilterMapper3_,          0xb79bb0b1, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_ISeekingPassThru_,        0x36b73883, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
TT_GUID(IID_IFileSinkFilter_,         0xa2104830, 0x7c70, 0x11cf, 0x8b, 0xce, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
TT_GUID(IID_IFileSinkFilter2_,        0x00855b90, 0xce1b, 0x11d0, 0xbd, 0x4f, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(IID_ICaptureGraphBuilder_,    0xbf87b6e0, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(IID_ICaptureGraphBuilder2_,   0x93e5a4e0, 0x2d50, 0x11d2, 0xab, 0xfa, 0x00, 0xa0, 0xc9, 0xc6, 0xe3, 0x8d);
TT_GUID(IID_IConfigAviMux_,           0x5acd6aa0, 0xf482, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
TT_GUID(IID_IDMOWrapperFilter_,       0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
TT_GUID(IID_IDvdControl_,             0xa70efe61, 0xe2a3, 0x11d0, 0xa9, 0xbe, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
TT_GUID(IID_IDvdInfo_,                0xa70efe60, 0xe2a3, 0x11d0, 0xa9, 0xbe, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
TT_GUID(IID_IDvdControl2_,            0x33bc7430, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
TT_GUID(IID_IDvdInfo2_,               0x34151510, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
TT_GUID(IID_IDvdGraphBuilder_,        0xfcc152b6, 0xf372, 0x11d0, 0x8e, 0x00, 0x00, 0xc0, 0x4f, 0xd7, 0xc0, 0x8b);
TT_GUID(IID_IAMTimeline_,             0x78530b74, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
TT_GUID(IID_IAMTimelineObj_,          0x78530b77, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
TT_GUID(IID_IMediaDet_,               0x65bd0710, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
TT_GUID(IID_IMediaObject_,            0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
TT_GUID(IID_IWMResizerProps_,         0x57665d4c, 0x0414, 0x4faa, 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33);
TT_GUID(IID_IWMPCore_,                0xd84cca99, 0xcce2, 0x11d2, 0x9e, 0xcc, 0x00, 0x00, 0xf8, 0x08, 0x59, 0x81);
TT_GUID(IID_IWMPCore2_,               0xbc17e5b7, 0x7561, 0x4c18, 0xbb, 0x90, 0x17, 0xd4, 0x85, 0x77, 0x56, 0x59);
TT_GUID(IID_IWMPCore3_,               0x7587c667, 0x628f, 0x499f, 0x88, 0xe7, 0x6a, 0x6f, 0x4e, 0x88, 0x84, 0x64);
TT_GUID(IID_IWMPPlayer_,              0x6bf52a4f, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
TT_GUID(IID_IWMPPlayer4_,             0x6c497d62, 0x8919, 0x413c, 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84);
TT_GUID(IID_IWMPPlaylist_,            0xd5f0f4f1, 0x130c, 0x11d3, 0xb1, 0x4e, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
TT_GUID(IID_IWMPMedia_,               0x94d55e95, 0x3fac, 0x11d3, 0xb1, 0x55, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
TT_GUID(IID_IWMPControls_,            0x74c09e02, 0xf828, 0x11d2, 0xa7, 0x4b, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x6e);
TT_GUID(IID_IWMPSettings_,            0x9104d1ab, 0x80c9, 0x4fed, 0xab, 0xf0, 0x2e, 0x64, 0x17, 0xa6, 0xdf, 0x14);
TT_GUID(IID_IWMPNetwork_,             0xec21b779, 0xedef, 0x462d, 0xbb, 0xa4, 0xad, 0x9d, 0xde, 0x2b, 0x29, 0xa7);
TT_GUID(IID__WMPOCXEvents_,           0x6bf52a51, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
TT_GUID(IID_IWMPEvents_,              0x19a6627b, 0xda9e, 0x47c1, 0xbb, 0x23, 0x00, 0xb5, 0xe6, 0x68, 0x23, 0x6a);
TT_GUID(IID_IWMPEvents2_,             0x1e7601fa, 0x47ea, 0x4107, 0x9e, 0xa9, 0x90, 0x04, 0xed, 0x96, 0x84, 0xff);
TT_GUID(IID_IWMPEvents3_,             0x1f504270, 0xa66b, 0x4223, 0x8e, 0x96, 0x26, 0xa0, 0x6c, 0x63, 0xd6, 0x9f);
TT_GUID(IID_IWMPEvents4_,             0x26dabcfa, 0x306b, 0x404d, 0x9a, 0x6f, 0x63, 0x0a, 0x84, 0x05, 0x04, 0x8d);
TT_GUID(IID_IProvideClassInfo_,       0xb196b283, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IProvideClassInfo2_,      0xa6bc3ac0, 0xdbaa, 0x11ce, 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IConnectionPointContainer_, 0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IConnectionPoint_,        0xb196b286, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IPersistStreamInit_,      0x7fd52380, 0x4e07, 0x101b, 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13);
TT_GUID(IID_IOleWindow_,              0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceObject_,       0x00000113, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceObjectWindowless_, 0x1c2056cc, 0x5ef4, 0x101b, 0x8b, 0xc8, 0x00, 0xaa, 0x00, 0x3e, 0x3b, 0x29);
TT_GUID(IID_IOleClientSite_,          0x00000118, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleControlSite_,         0xb196b289, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IOleInPlaceSite_,         0x00000119, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceSiteEx_,       0x9c2cad80, 0x3424, 0x11cf, 0xb6, 0x70, 0x00, 0xaa, 0x00, 0x4c, 0xd6, 0xd8);
TT_GUID(IID_IOleInPlaceSiteWindowless_, 0x922eada0, 0x3424, 0x11cf, 0xb6, 0x70, 0x00, 0xaa, 0x00, 0x4c, 0xd6, 0xd8);
TT_GUID(IID_ITypeInfo_,               0x00020401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IVMRSurfaceAllocator_,    0x31ce832e, 0x4484, 0x458b, 0x8c, 0xca, 0xf4, 0xd7, 0xe3, 0xdb, 0x0b, 0x52);
TT_GUID(IID_IVMRImagePresenter_,      0xce704fe7, 0xe71e, 0x41fb, 0xba, 0xa2, 0xc4, 0x40, 0x3e, 0x11, 0x82, 0xf5);
TT_GUID(IID_IAMFilterData_,           0x97f7c4d4, 0x547b, 0x4a5f, 0x83, 0x32, 0x53, 0x64, 0x30, 0xad, 0x2e, 0x4d);
TT_GUID(IID_IKsPropertySet_,          0x31efac30, 0x515c, 0x11d0, 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
TT_GUID(AMPROPSETID_Pin_,             0x9b00f101, 0x1567, 0x11d1, 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(PIN_CATEGORY_CAPTURE_,        0xfb6c4281, 0x0353, 0x11d1, 0x90, 0x5f, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);
TT_GUID(PIN_CATEGORY_PREVIEW_,        0xfb6c4282, 0x0353, 0x11d1, 0x90, 0x5f, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);
TT_GUID(MEDIASUBTYPE_ARGB32_,         0x773c9ac0, 0x3274, 0x11d0, 0xb7, 0x24, 0x00, 0xaa, 0x00, 0x6c, 0x1a, 0x01);
TT_GUID(MEDIASUBTYPE_RGB8_,           0xe436eb7a, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_CLJR_,           0x524a4c43, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(MEDIASUBTYPE_UYVY_,           0x59565955, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(MEDIASUBTYPE_Y41P_,           0x50313459, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(IID_IAMStreamSelect_,         0xc1960960, 0x17f5, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_IPersistPropertyBag_,     0x37d84f60, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IConfigInterleaving_,     0xbee3d220, 0x157b, 0x11d0, 0xbd, 0x23, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(IID_IAMTimelineGroup_,        0x9eed4f00, 0xb8a6, 0x11d2, 0x80, 0x23, 0x00, 0xc0, 0xdf, 0x10, 0xd4, 0x34);
TT_GUID(IID_IAMBufferNegotiation_,    0x56ed71a0, 0xaf5f, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
TT_GUID(IID_IAMStreamConfig_,         0xc6e13340, 0x30ac, 0x11d0, 0xa1, 0x8c, 0x00, 0xa0, 0xc9, 0x11, 0x89, 0x56);
TT_GUID(IID_IDirectDraw7_ds,          0x15e65ec0, 0x3b9c, 0x11d2, 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b);
TT_GUID(IID_IMpegAudioDecoder_,       0xb45dd570, 0x3c77, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(MEDIASUBTYPE_MPEG1AudioPayload_, 0x00000050, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(MEDIASUBTYPE_MPEG1Packet_,       0xe436eb80, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_MPEG1Payload_,      0xe436eb81, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

/* ================================================================== Safe pointer & string helpers */

static inline bool probe_qi_args(const GUID &iid, void **out, GUID *copy_iid)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return false;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return false;
    memcpy(copy_iid, piid, sizeof(GUID));
    return true;
}

template <class T>
static std::shared_ptr<T> make_com_shared(T *p, bool addref = true)
{
    if (!p) return {};
    if (addref) tt::com_addref_safe(p);
    return std::shared_ptr<T>(p, [](T *x) { tt::com_release_safe(x); });
}

static void *co_zalloc(size_t n)
{
    void *p = tt_CoTaskMemAlloc(n);
    if (p) memset(p, 0, n);
    return p;
}

static void safe_mt_free(AM_MEDIA_TYPE *mt)
{
    if (!mt) return;
    BYTE *fmt = mt->pbFormat;
    tt::IUnknown *unk = mt->pUnk;
    mt->pbFormat = nullptr;
    mt->cbFormat = 0;
    mt->pUnk = nullptr;
    if (fmt) tt_CoTaskMemFree(fmt);
    tt::com_release_safe(unk);
}

static void release_out_pin_conn(IMemAllocator_ *&alloc, IMemInputPin_ *&input)
{
    IMemAllocator_ *a = alloc; alloc = nullptr;
    IMemInputPin_ *in = input; input = nullptr;
    tt::CallRefs refs;
    if (in) refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
    if (a) {
        refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
        if (tt_probe_com_slots(a, { 6 })) { tt::AppCall app; a->Decommit(); }
    }
}

static HRESULT safe_mt_copy(AM_MEDIA_TYPE *dst, const AM_MEDIA_TYPE *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(*dst)) || !src || !tt_mem_readable(src, sizeof(*src)))
        return E_POINTER;
    AM_MEDIA_TYPE tmp{};
    memcpy(&tmp, src, sizeof(tmp));
    BYTE *fmt_copy = nullptr;
    if (tmp.cbFormat > 0) {
        if (!tmp.pbFormat) {
            tmp.cbFormat = 0;
        } else {
            if (tmp.cbFormat > 16u * 1024u * 1024u) return E_OUTOFMEMORY;
            if (!tt_mem_readable(tmp.pbFormat, tmp.cbFormat)) return E_POINTER;
            fmt_copy = (BYTE *)tt_CoTaskMemAlloc(tmp.cbFormat);
            if (!fmt_copy) return E_OUTOFMEMORY;
            memcpy(fmt_copy, tmp.pbFormat, tmp.cbFormat);
        }
    } else {
        tmp.pbFormat = nullptr;
    }
    if (tmp.pUnk) {
        if (!tt_probe_com_iface(tmp.pUnk, 3, true)) {
            if (fmt_copy) tt_CoTaskMemFree(fmt_copy);
            return E_POINTER;
        }
        tt::com_addref_safe(tmp.pUnk);
    }
    tmp.pbFormat = fmt_copy;
    memcpy(dst, &tmp, sizeof(tmp));
    return S_OK;
}

static std::shared_ptr<AM_MEDIA_TYPE> make_mt_shared(const AM_MEDIA_TYPE *src, HRESULT *out_hr)
{
    if (out_hr) *out_hr = S_OK;
    if (!src) return {};
    AM_MEDIA_TYPE *p = new (std::nothrow) AM_MEDIA_TYPE{};
    if (!p) { if (out_hr) *out_hr = E_OUTOFMEMORY; return {}; }
    HRESULT hr = safe_mt_copy(p, src);
    if (hr < 0) {
        delete p;
        if (out_hr) *out_hr = hr;
        return {};
    }
    return std::shared_ptr<AM_MEDIA_TYPE>(p, [](AM_MEDIA_TYPE *x) {
        if (x) { safe_mt_free(x); delete x; }
    });
}

static inline bool safe_double_to_reftime(double t, REFERENCE_TIME *out)
{
    if (!std::isfinite(t) || fabs(t) > 9.2e11) return false;
    *out = (REFERENCE_TIME)(t * 1e7);
    return true;
}

static bool safe_read_wstr(const WCHAR *s, size_t max_chars, std::u16string *out) { return out && tt_read_guest_wstr(s, *out, max_chars); }

static std::u16string guid_to_u16(const GUID &g)
{
    return tt_guid_format_w(g, true, true);
}

static bool parse_guid_u16(const std::u16string &s, size_t off, GUID *out)
{
    if (!out || off > s.size() || s.size() - off < 38) return false;
    return tt_guid_parse_w(s.data() + off, 38, out, TT_GUID_BRACED_ONLY);
}

static WCHAR *co_dup_u16(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static BSTR alloc_bstr_u16(const std::u16string &s)
{
    return tt_SysAllocStringLen((const WCHAR *)s.data(), (UINT)s.size());
}

static bool u16_ieq(const std::u16string &a, const char16_t *b) { return b && tt_u16_ieq(a, b); }

static HRESULT co_create_helper(const GUID &clsid, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    HRESULT hr = tt_com_create(clsid, iid, out);
    if (hr == REGDB_E_CLASSNOTREG) {
        typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        auto fn = (cci_t)tt_builtin_lookup("ole32", "CoCreateInstance");
        if (fn) hr = fn(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &iid, out);
    }
    return hr;
}

static HRESULT co_create_agg_via_ole32(const GUID &clsid, tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    auto fn = (cci_t)tt_builtin_lookup("ole32", "CoCreateInstance");
    if (fn) {
        HRESULT hr = fn(&clsid, outer, 1 /* CLSCTX_INPROC_SERVER */, &iid, out);
        if (hr != (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */) return hr;
    }
    if (outer) return CLASS_E_NOAGGREGATION;
    return tt_com_create(clsid, iid, out);
}

/* ================================================================== COM Interfaces (exact SDK vtable order) */

struct IPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *name, VARIANT *var, tt::IUnknown *err_log) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *name, VARIANT *var) = 0;
};

struct ICreateDevEnum_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateClassEnumerator(const GUID &clsidDeviceClass, ttcom::IEnumMoniker **ppEnumMoniker, DWORD dwFlags) = 0;
};

/* IFilterMapper / IFilterMapper2 / IFilterMapper3 */
struct REGFILTER_ { GUID Clsid; WCHAR *Name; };
struct IEnumRegFilters_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cFilters, REGFILTER_ **apRegFilter, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cFilters) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumRegFilters_ **ppEnum) = 0;
};
struct IFilterMapper_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterFilter(GUID clsid, const WCHAR *Name, DWORD dwMerit) = 0;
    virtual HRESULT WINAPI RegisterFilterInstance(GUID clsid, const WCHAR *Name, GUID *MRId) = 0;
    virtual HRESULT WINAPI RegisterPin(GUID Filter, const WCHAR *Name, BOOL bRendered, BOOL bOutput, BOOL bZero, BOOL bMany, GUID ConnectsToFilter, const WCHAR *ConnectsToPin) = 0;
    virtual HRESULT WINAPI RegisterPinType(GUID clsFilter, const WCHAR *strName, GUID clsMajorType, GUID clsSubType) = 0;
    virtual HRESULT WINAPI UnregisterFilter(GUID Filter) = 0;
    virtual HRESULT WINAPI UnregisterFilterInstance(GUID MRId) = 0;
    virtual HRESULT WINAPI UnregisterPin(GUID Filter, const WCHAR *Name) = 0;
    virtual HRESULT WINAPI EnumMatchingFilters(IEnumRegFilters_ **ppEnum, DWORD dwMerit, BOOL bInputNeeded, GUID clsInMaj, GUID clsInSub, BOOL bRender, BOOL bOutputNeeded, GUID clsOutMaj, GUID clsOutSub) = 0;
};

struct REGPINTYPES_ { const GUID *clsMajorType; const GUID *clsMinorType; };
struct REGFILTERPINS_ {
    WCHAR *strName; BOOL bRendered, bOutput, bZero, bMany;
    const GUID *clsConnectsToFilter; const WCHAR *strConnectsToPin;
    UINT nMediaTypes; const REGPINTYPES_ *lpMediaType;
};
struct REGPINMEDIUM_ { GUID clsMedium; DWORD dw1, dw2; };
struct REGFILTERPINS2_ {
    DWORD dwFlags; UINT cInstances, nMediaTypes; const REGPINTYPES_ *lpMediaType;
    UINT nMediums; const REGPINMEDIUM_ *lpMedium; const GUID *clsPinCategory;
};
struct REGFILTER2_ {
    DWORD dwVersion, dwMerit;
    union {
        struct { ULONG cPins; const REGFILTERPINS_ *rgPins; };
        struct { ULONG cPins2; const REGFILTERPINS2_ *rgPins2; };
    };
};

struct IFilterMapper2_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateCategory(const GUID &clsidCategory, DWORD dwCategoryMerit, const WCHAR *Description) = 0;
    virtual HRESULT WINAPI UnregisterFilter(const GUID *pclsidCategory, const WCHAR *szInstance, const GUID &Filter) = 0;
    virtual HRESULT WINAPI RegisterFilter(const GUID &clsidFilter, const WCHAR *Name, ttcom::IMoniker **ppMoniker, const GUID *pclsidCategory, const WCHAR *szInstance, const REGFILTER2_ *prf2) = 0;
    virtual HRESULT WINAPI EnumMatchingFilters(ttcom::IEnumMoniker **ppEnum, DWORD dwFlags, BOOL bExactMatch, DWORD dwMerit, BOOL bInputNeeded, DWORD cInputTypes, const GUID *pInputTypes, const REGPINMEDIUM_ *pMedIn, const GUID *pPinCategoryIn, BOOL bRender, BOOL bOutputNeeded, DWORD cOutputTypes, const GUID *pOutputTypes, const REGPINMEDIUM_ *pMedOut, const GUID *pPinCategoryOut) = 0;
};
struct IFilterMapper3_ : IFilterMapper2_ {
    virtual HRESULT WINAPI GetICreateDevEnum(ICreateDevEnum_ **ppEnum) = 0;
};
struct IAMFilterData_ : tt::IUnknown {
    virtual HRESULT WINAPI ParseFilterData(BYTE *rgbFilterData, ULONG cb, BYTE **ppRegFilter2) = 0;
    virtual HRESULT WINAPI CreateFilterData(const REGFILTER2_ *prf2, BYTE **prgbFilterData, ULONG *pcb) = 0;
};
struct IAMStreamSelect_ : tt::IUnknown {
    virtual HRESULT WINAPI Count(DWORD *streams) = 0;
    virtual HRESULT WINAPI Info(LONG index, AM_MEDIA_TYPE **media_type, DWORD *flags, LCID *lcid,
                                DWORD *group, WCHAR **name, tt::IUnknown **object, tt::IUnknown **unknown) = 0;
    virtual HRESULT WINAPI Enable(LONG index, DWORD flags) = 0;
};
struct IEnumDMO_ds : tt::IUnknown {
    virtual HRESULT WINAPI Next(DWORD cItemsToFetch, GUID *pCLSID, WCHAR **Names, DWORD *pcItemsFetched) = 0;
    virtual HRESULT WINAPI Skip(DWORD cItemsToSkip) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumDMO_ds **ppEnum) = 0;
};
struct IKsPropertySet_ : tt::IUnknown {
    virtual HRESULT WINAPI Set(const GUID &guidPropSet, DWORD dwPropID, void *pInstanceData, DWORD cbInstanceData, void *pPropData, DWORD cbPropData) = 0;
    virtual HRESULT WINAPI Get(const GUID &guidPropSet, DWORD dwPropID, void *pInstanceData, DWORD cbInstanceData, void *pPropData, DWORD cbPropData, DWORD *pcbReturned) = 0;
    virtual HRESULT WINAPI QuerySupported(const GUID &guidPropSet, DWORD dwPropID, DWORD *pTypeSupport) = 0;
};
struct IAMBufferNegotiation_ : tt::IUnknown {
    virtual HRESULT WINAPI SuggestAllocatorProperties(const ALLOCATOR_PROPERTIES *pprop) = 0;
    virtual HRESULT WINAPI GetAllocatorProperties(ALLOCATOR_PROPERTIES *pprop) = 0;
};
struct AUDIO_STREAM_CONFIG_CAPS_ {
    GUID guid;
    ULONG MinimumChannels, MaximumChannels, ChannelsGranularity;
    ULONG MinimumBitsPerSample, MaximumBitsPerSample, BitsPerSampleGranularity;
    ULONG MinimumSampleFrequency, MaximumSampleFrequency, SampleFrequencyGranularity;
};
struct IAMStreamConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFormat(AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI GetFormat(AM_MEDIA_TYPE **ppmt) = 0;
    virtual HRESULT WINAPI GetNumberOfCapabilities(int *piCount, int *piSize) = 0;
    virtual HRESULT WINAPI GetStreamCaps(int iIndex, AM_MEDIA_TYPE **ppmt, BYTE *pSCC) = 0;
};

/* ISeekingPassThru */
struct ISeekingPassThru_ : tt::IUnknown {
    virtual HRESULT WINAPI Init(BOOL bSupportRendering, IPin_ *pPin) = 0;
};

/* IFileSinkFilter / IFileSinkFilter2 */
struct IFileSinkFilter_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFileName(const WCHAR *pszFileName, const AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName, AM_MEDIA_TYPE *pmt) = 0;
};
struct IFileSinkFilter2_ : IFileSinkFilter_ {
    virtual HRESULT WINAPI SetMode(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetMode(DWORD *pdwFlags) = 0;
};

/* IConfigAviMux / IConfigInterleaving / IPersistPropertyBag */
struct IConfigAviMux_ : tt::IUnknown {
    virtual HRESULT WINAPI SetMasterStream(LONG iStream) = 0;
    virtual HRESULT WINAPI GetMasterStream(LONG *pStream) = 0;
    virtual HRESULT WINAPI SetOutputCompatibilityIndex(BOOL fOldIndex) = 0;
    virtual HRESULT WINAPI GetOutputCompatibilityIndex(BOOL *pfOldIndex) = 0;
};
struct IConfigInterleaving_ : tt::IUnknown {
    virtual HRESULT WINAPI put_Mode(int mode) = 0;
    virtual HRESULT WINAPI get_Mode(int *pMode) = 0;
    virtual HRESULT WINAPI put_Interleaving(const REFERENCE_TIME *prtInterleave, const REFERENCE_TIME *prtPreroll) = 0;
    virtual HRESULT WINAPI get_Interleaving(REFERENCE_TIME *prtInterleave, REFERENCE_TIME *prtPreroll) = 0;
};
struct IPersistPropertyBag_ : IPersist_ {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_ *pPropBag, tt::IUnknown *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_ *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};

/* ICaptureGraphBuilder / ICaptureGraphBuilder2 */
struct ICaptureGraphBuilder_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFiltergraph(IGraphBuilder_ *pfg) = 0;
    virtual HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **ppfg) = 0;
    virtual HRESULT WINAPI SetOutputFileName(const GUID *pType, const WCHAR *lpstrFile, IBaseFilter_ **ppf, IFileSinkFilter_ **ppSink) = 0;
    virtual HRESULT WINAPI FindInterface(const GUID *pCategory, IBaseFilter_ *pf, const GUID &riid, void **ppint) = 0;
    virtual HRESULT WINAPI RenderStream(const GUID *pCategory, tt::IUnknown *pSource, IBaseFilter_ *pfCompressor, IBaseFilter_ *pfRenderer) = 0;
    virtual HRESULT WINAPI ControlStream(const GUID *pCategory, IBaseFilter_ *pFilter, REFERENCE_TIME *pstart, REFERENCE_TIME *pstop, WORD wStartCookie, WORD wStopCookie) = 0;
    virtual HRESULT WINAPI AllocCapFile(const WCHAR *lpstr, ULONGLONG dwlSize) = 0;
    virtual HRESULT WINAPI CopyCaptureFile(WCHAR *lpwstrOld, WCHAR *lpwstrNew, int fAllowEscAbort, tt::IUnknown *pCallback) = 0;
};
struct ICaptureGraphBuilder2_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFiltergraph(IGraphBuilder_ *pfg) = 0;
    virtual HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **ppfg) = 0;
    virtual HRESULT WINAPI SetOutputFileName(const GUID *pType, const WCHAR *lpstrFile, IBaseFilter_ **ppf, IFileSinkFilter_ **ppSink) = 0;
    virtual HRESULT WINAPI FindInterface(const GUID *pCategory, const GUID *pType, IBaseFilter_ *pf, const GUID &riid, void **ppint) = 0;
    virtual HRESULT WINAPI RenderStream(const GUID *pCategory, const GUID *pType, tt::IUnknown *pSource, IBaseFilter_ *pfCompressor, IBaseFilter_ *pfRenderer) = 0;
    virtual HRESULT WINAPI ControlStream(const GUID *pCategory, const GUID *pType, IBaseFilter_ *pFilter, REFERENCE_TIME *pstart, REFERENCE_TIME *pstop, WORD wStartCookie, WORD wStopCookie) = 0;
    virtual HRESULT WINAPI AllocCapFile(const WCHAR *lpstr, ULONGLONG dwlSize) = 0;
    virtual HRESULT WINAPI CopyCaptureFile(WCHAR *lpwstrOld, WCHAR *lpwstrNew, int fAllowEscAbort, tt::IUnknown *pCallback) = 0;
    virtual HRESULT WINAPI FindPin(tt::IUnknown *pSource, PIN_DIRECTION pindir, const GUID *pCategory, const GUID *pType, BOOL fUnconnected, int num, IPin_ **ppPin) = 0;
};

/* amstream / mmstream / austream / ddstream */
typedef LONGLONG STREAM_TIME_;
enum STREAM_TYPE_ : DWORD { STREAMTYPE_READ_ = 0, STREAMTYPE_WRITE_ = 1, STREAMTYPE_TRANSFORM_ = 2 };
enum STREAM_STATE_ : DWORD { STREAMSTATE_STOP_ = 0, STREAMSTATE_RUN_ = 1 };

struct IMediaStream_;
struct IStreamSample_;
struct IAMMediaStream_;
struct IMediaStreamFilter_;
struct IAMMultiMediaStream_;

struct IMultiMediaStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetInformation(DWORD *pdwFlags, STREAM_TYPE_ *pStreamType) = 0;
    virtual HRESULT WINAPI GetMediaStream(const GUID &idPurpose, IMediaStream_ **ppMediaStream) = 0;
    virtual HRESULT WINAPI EnumMediaStreams(LONG Index, IMediaStream_ **ppMediaStream) = 0;
    virtual HRESULT WINAPI GetState(STREAM_STATE_ *pCurrentState) = 0;
    virtual HRESULT WINAPI SetState(STREAM_STATE_ NewState) = 0;
    virtual HRESULT WINAPI GetTime(STREAM_TIME_ *pCurrentTime) = 0;
    virtual HRESULT WINAPI GetDuration(STREAM_TIME_ *pDuration) = 0;
    virtual HRESULT WINAPI Seek(STREAM_TIME_ SeekTime) = 0;
    virtual HRESULT WINAPI GetEndOfStreamEventHandle(HANDLE *phEOS) = 0;
};
struct IAMMultiMediaStream_ : IMultiMediaStream_ {
    virtual HRESULT WINAPI Initialize(STREAM_TYPE_ StreamType, DWORD dwFlags, IGraphBuilder_ *pFilterGraph) = 0;
    virtual HRESULT WINAPI GetFilterGraph(IGraphBuilder_ **ppGraphBuilder) = 0;
    virtual HRESULT WINAPI GetFilter(IMediaStreamFilter_ **ppFilter) = 0;
    virtual HRESULT WINAPI AddMediaStream(tt::IUnknown *pStreamObject, const GUID *PurposeId, DWORD dwFlags, IMediaStream_ **ppNewStream) = 0;
    virtual HRESULT WINAPI OpenFile(const WCHAR *pszFileName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OpenMoniker(ttcom::IBindCtx *pCtx, ttcom::IMoniker *pMoniker, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Render(DWORD dwFlags) = 0;
};
struct IDirectShowStream_ : IDispatch {
    virtual HRESULT WINAPI get_FileName(BSTR *pVal) = 0;
    virtual HRESULT WINAPI put_FileName(BSTR newVal) = 0;
    virtual HRESULT WINAPI get_Video(DWORD *pVal) = 0;
    virtual HRESULT WINAPI put_Video(DWORD newVal) = 0;
    virtual HRESULT WINAPI get_Audio(DWORD *pVal) = 0;
    virtual HRESULT WINAPI put_Audio(DWORD newVal) = 0;
};
struct IMediaStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMultiMediaStream(IMultiMediaStream_ **ppMultiMediaStream) = 0;
    virtual HRESULT WINAPI GetInformation(GUID *pPurposeId, STREAM_TYPE_ *pType) = 0;
    virtual HRESULT WINAPI SetSameFormat(IMediaStream_ *pStreamThatHasDesiredFormat, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI AllocateSample(DWORD dwFlags, IStreamSample_ **ppSample) = 0;
    virtual HRESULT WINAPI CreateSharedSample(IStreamSample_ *pExistingSample, DWORD dwFlags, IStreamSample_ **ppNewSample) = 0;
    virtual HRESULT WINAPI SendEndOfStream(DWORD dwFlags) = 0;
};
struct IAMMediaStream_ : IMediaStream_ {
    virtual HRESULT WINAPI Initialize(tt::IUnknown *pSourceObject, DWORD dwFlags, const GUID &PurposeId, STREAM_TYPE_ StreamType) = 0;
    virtual HRESULT WINAPI SetState(FILTER_STATE State) = 0;
    virtual HRESULT WINAPI JoinAMMultiMediaStream(IAMMultiMediaStream_ *pAMMultiMediaStream) = 0;
    virtual HRESULT WINAPI JoinFilter(IMediaStreamFilter_ *pMediaStreamFilter) = 0;
    virtual HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *pFilterGraph) = 0;
};
struct IMediaStreamFilter_ : IBaseFilter_ {
    virtual HRESULT WINAPI AddMediaStream(IAMMediaStream_ *pAMMediaStream) = 0;
    virtual HRESULT WINAPI GetMediaStream(const GUID &idPurpose, IMediaStream_ **ppMediaStream) = 0;
    virtual HRESULT WINAPI EnumMediaStreams(LONG Index, IMediaStream_ **ppMediaStream) = 0;
    virtual HRESULT WINAPI SupportSeeking(BOOL bRenderer) = 0;
    virtual HRESULT WINAPI ReferenceTimeToStreamTime(REFERENCE_TIME *pTime) = 0;
    virtual HRESULT WINAPI GetCurrentStreamTime(REFERENCE_TIME *pCurrentStreamTime) = 0;
    virtual HRESULT WINAPI WaitUntil(REFERENCE_TIME WaitStreamTime) = 0;
    virtual HRESULT WINAPI Flush(BOOL bCancelEOS) = 0;
    virtual HRESULT WINAPI EndOfStream() = 0;
};
struct IStreamSample_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMediaStream(IMediaStream_ **ppMediaStream) = 0;
    virtual HRESULT WINAPI GetSampleTimes(STREAM_TIME_ *pStartTime, STREAM_TIME_ *pEndTime, STREAM_TIME_ *pCurrentTime) = 0;
    virtual HRESULT WINAPI SetSampleTimes(const STREAM_TIME_ *pStartTime, const STREAM_TIME_ *pEndTime) = 0;
    virtual HRESULT WINAPI Update(DWORD dwFlags, HANDLE hEvent, void *pfnAPC, DWORD dwAPCData) = 0;
    virtual HRESULT WINAPI CompletionStatus(DWORD dwFlags, DWORD dwMilliseconds) = 0;
};
struct IMemoryData_ : tt::IUnknown {
    virtual HRESULT WINAPI SetBuffer(DWORD cbSize, BYTE *pbData, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetInfo(DWORD *pdwLength, BYTE **ppbData, DWORD *pcbActualData) = 0;
    virtual HRESULT WINAPI SetActual(DWORD cbDataValid) = 0;
};
struct IAudioData_ : IMemoryData_ {
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX_DS *pWaveFormatCurrent) = 0;
    virtual HRESULT WINAPI SetFormat(const WAVEFORMATEX_DS *lpWaveFormat) = 0;
};
struct IAudioStreamSample_ : IStreamSample_ {
    virtual HRESULT WINAPI GetAudioData(IAudioData_ **ppAudio) = 0;
};
struct IAudioMediaStream_ : IMediaStream_ {
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX_DS *pWaveFormatCurrent) = 0;
    virtual HRESULT WINAPI SetFormat(const WAVEFORMATEX_DS *lpWaveFormat) = 0;
    virtual HRESULT WINAPI CreateSample(IAudioData_ *pAudioData, DWORD dwFlags, IAudioStreamSample_ **ppSample) = 0;
};
struct IDirectDrawStreamSample_ : IStreamSample_ {
    virtual HRESULT WINAPI GetSurface(tt::IUnknown **ppDirectDrawSurface, RECT *pRect) = 0;
    virtual HRESULT WINAPI SetRect(const RECT *pRect) = 0;
};
struct IDirectDrawMediaSample_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSurfaceAndReleaseLock(tt::IUnknown **ppDirectDrawSurface, RECT *pRect) = 0;
    virtual HRESULT WINAPI LockMediaSamplePointer() = 0;
};
struct IDirectDrawMediaStream_ : IMediaStream_ {
    virtual HRESULT WINAPI GetFormat(void *pDDSDCurrent, tt::IUnknown **ppDirectDrawPalette, void *pDDSDDesired, DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI SetFormat(const void *pDDSurfaceDesc, tt::IUnknown *pDirectDrawPalette) = 0;
    virtual HRESULT WINAPI GetDirectDraw(tt::IUnknown **ppDirectDraw) = 0;
    virtual HRESULT WINAPI SetDirectDraw(tt::IUnknown *pDirectDraw) = 0;
    virtual HRESULT WINAPI CreateSample(tt::IUnknown *pSurface, const RECT *pRect, DWORD dwFlags, IDirectDrawStreamSample_ **ppSample) = 0;
    virtual HRESULT WINAPI GetTimePerFrame(STREAM_TIME_ *pFrameTime) = 0;
};

/* qasf */
struct IDMOWrapperFilter_ : tt::IUnknown {
    virtual HRESULT WINAPI Init(const GUID &clsid, const GUID &category) = 0;
};

/* qdvd */
struct DVD_HMSF_TIMECODE_ { BYTE bHours, bMinutes, bSeconds, bFrames; };
struct DVD_PLAYBACK_LOCATION2_ { ULONG TitleNum, ChapterNum; DVD_HMSF_TIMECODE_ TimeCode; ULONG TimeCodeFlags; };
struct DVD_DECODER_CAPS_ {
    DWORD dwSize, dwAudioCaps;
    double dFwdMaxRateVideo, dFwdMaxRateAudio, dFwdMaxRateSP, dBwdMaxRateVideo, dBwdMaxRateAudio, dBwdMaxRateSP;
    DWORD dwRes1, dwRes2, dwRes3, dwRes4;
};
struct AM_DVD_RENDERSTATUS_ {
    HRESULT hrVPEStatus;
    BOOL bDvdVolInvalid, bDvdVolUnknown, bNoLine21In, bNoLine21Out;
    int iNumStreams, iNumStreamsFailed;
    DWORD dwFailedStreamsFlag;
};
struct IDvdControl_ : tt::IUnknown {
    virtual HRESULT WINAPI TitlePlay(ULONG) = 0;
    virtual HRESULT WINAPI ChapterPlay(ULONG, ULONG) = 0;
    virtual HRESULT WINAPI TimePlay(ULONG, ULONG) = 0;
    virtual HRESULT WINAPI StopForResume() = 0;
    virtual HRESULT WINAPI GoUp() = 0;
    virtual HRESULT WINAPI TimeSearch(ULONG) = 0;
    virtual HRESULT WINAPI ChapterSearch(ULONG) = 0;
    virtual HRESULT WINAPI PrevPGSearch() = 0;
    virtual HRESULT WINAPI TopPGSearch() = 0;
    virtual HRESULT WINAPI NextPGSearch() = 0;
    virtual HRESULT WINAPI ForwardScan(double) = 0;
    virtual HRESULT WINAPI BackwardScan(double) = 0;
    virtual HRESULT WINAPI MenuCall(DWORD) = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI UpperButtonSelect() = 0;
    virtual HRESULT WINAPI LowerButtonSelect() = 0;
    virtual HRESULT WINAPI LeftButtonSelect() = 0;
    virtual HRESULT WINAPI RightButtonSelect() = 0;
    virtual HRESULT WINAPI ButtonActivate() = 0;
    virtual HRESULT WINAPI ButtonSelectActivate(ULONG) = 0;
    virtual HRESULT WINAPI StillOff() = 0;
    virtual HRESULT WINAPI PauseOn() = 0;
    virtual HRESULT WINAPI PauseOff() = 0;
    virtual HRESULT WINAPI MenuLanguageSelect(LCID) = 0;
    virtual HRESULT WINAPI AudioStreamChange(ULONG) = 0;
    virtual HRESULT WINAPI SubpictureStreamChange(ULONG, BOOL) = 0;
    virtual HRESULT WINAPI AngleChange(ULONG) = 0;
    virtual HRESULT WINAPI ParentalLevelSelect(ULONG) = 0;
    virtual HRESULT WINAPI ParentalCountrySelect(WORD) = 0;
    virtual HRESULT WINAPI KaraokeAudioPresentationModeChange(ULONG) = 0;
    virtual HRESULT WINAPI VideoModePreference(ULONG) = 0;
    virtual HRESULT WINAPI SetRoot(const WCHAR *) = 0;
    virtual HRESULT WINAPI MouseActivate(POINT) = 0;
    virtual HRESULT WINAPI MouseSelect(POINT) = 0;
    virtual HRESULT WINAPI ChapterPlayAutoStop(ULONG, ULONG, ULONG) = 0;
};
struct IDvdInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentDomain(DWORD *) = 0;
    virtual HRESULT WINAPI GetCurrentLocation(void *) = 0;
    virtual HRESULT WINAPI GetTotalTitleTime(ULONG *) = 0;
    virtual HRESULT WINAPI GetCurrentButton(ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetCurrentAngle(ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetCurrentAudio(ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetCurrentSubpicture(ULONG *, ULONG *, BOOL *) = 0;
    virtual HRESULT WINAPI GetCurrentUOPS(ULONG *) = 0;
    virtual HRESULT WINAPI GetAllSPRMs(void *) = 0;
    virtual HRESULT WINAPI GetAllGPRMs(void *) = 0;
    virtual HRESULT WINAPI GetAudioLanguage(ULONG, LCID *) = 0;
    virtual HRESULT WINAPI GetSubpictureLanguage(ULONG, LCID *) = 0;
    virtual HRESULT WINAPI GetTitleAttributes(ULONG, void *) = 0;
    virtual HRESULT WINAPI GetVMGAttributes(void *) = 0;
    virtual HRESULT WINAPI GetCurrentVideoAttributes(void *) = 0;
    virtual HRESULT WINAPI GetCurrentAudioAttributes(void *) = 0;
    virtual HRESULT WINAPI GetCurrentSubpictureAttributes(void *) = 0;
    virtual HRESULT WINAPI GetCurrentVolumeInfo(ULONG *, ULONG *, DWORD *, ULONG *) = 0;
    virtual HRESULT WINAPI GetDVDTextInfo(BYTE *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI GetPlayerParentalLevel(ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetNumberOfChapters(ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI GetTitleParentalLevels(ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI GetRoot(char *, ULONG, ULONG *) = 0;
};
struct IDvdControl2_ : tt::IUnknown {
    virtual HRESULT WINAPI PlayTitle(ULONG title, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayChapterInTitle(ULONG title, ULONG chapter, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayTimeInTitle(ULONG title, DVD_HMSF_TIMECODE_ *time, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI ReturnFromSubmenu(DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayAtTime(DVD_HMSF_TIMECODE_ *time, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayChapter(ULONG chapter, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayPrevChapter(DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI ReplayChapter(DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayNextChapter(DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayForwards(double speed, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayBackwards(double speed, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI ShowMenu(DWORD id, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI Resume(DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SelectRelativeButton(DWORD button) = 0;
    virtual HRESULT WINAPI ActivateButton() = 0;
    virtual HRESULT WINAPI SelectButton(ULONG button) = 0;
    virtual HRESULT WINAPI SelectAndActivateButton(ULONG button) = 0;
    virtual HRESULT WINAPI StillOff() = 0;
    virtual HRESULT WINAPI Pause(BOOL enable) = 0;
    virtual HRESULT WINAPI SelectAudioStream(ULONG stream, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SelectSubpictureStream(ULONG stream, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SetSubpictureState(BOOL enable, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SelectAngle(ULONG angle, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SelectParentalLevel(ULONG level) = 0;
    virtual HRESULT WINAPI SelectParentalCountry(BYTE country[2]) = 0;
    virtual HRESULT WINAPI SelectKaraokeAudioPresentationMode(ULONG mode) = 0;
    virtual HRESULT WINAPI SelectVideoModePreference(ULONG mode) = 0;
    virtual HRESULT WINAPI SetDVDDirectory(const WCHAR *path) = 0;
    virtual HRESULT WINAPI ActivateAtPosition(POINT point) = 0;
    virtual HRESULT WINAPI SelectAtPosition(POINT point) = 0;
    virtual HRESULT WINAPI PlayChaptersAutoStop(ULONG title, ULONG chapter, ULONG count, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI AcceptParentalLevelChange(BOOL accept) = 0;
    virtual HRESULT WINAPI SetOption(DWORD flag, BOOL option) = 0;
    virtual HRESULT WINAPI SetState(tt::IUnknown *state, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI PlayPeriodInTitleAutoStop(ULONG title, DVD_HMSF_TIMECODE_ *start_time, DVD_HMSF_TIMECODE_ *end_time, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SetGRPM(ULONG index, WORD value, DWORD flags, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI SelectDefaultMenuLanguage(LCID language) = 0;
    virtual HRESULT WINAPI SelectDefaultAudioLanguage(LCID language, DWORD extension) = 0;
    virtual HRESULT WINAPI SelectDefaultSubpictureLanguage(LCID language, DWORD extension) = 0;
};
struct IDvdInfo2_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentDomain(DWORD *domain) = 0;
    virtual HRESULT WINAPI GetCurrentLocation(DVD_PLAYBACK_LOCATION2_ *location) = 0;
    virtual HRESULT WINAPI GetTotalTitleTime(DVD_HMSF_TIMECODE_ *time, ULONG *flags) = 0;
    virtual HRESULT WINAPI GetCurrentButton(ULONG *count, ULONG *current) = 0;
    virtual HRESULT WINAPI GetCurrentAngle(ULONG *count, ULONG *current) = 0;
    virtual HRESULT WINAPI GetCurrentAudio(ULONG *count, ULONG *current) = 0;
    virtual HRESULT WINAPI GetCurrentSubpicture(ULONG *count, ULONG *current, BOOL *enable) = 0;
    virtual HRESULT WINAPI GetCurrentUOPS(ULONG *uops) = 0;
    virtual HRESULT WINAPI GetAllSPRMs(void *regs) = 0;
    virtual HRESULT WINAPI GetAllGPRMs(void *regs) = 0;
    virtual HRESULT WINAPI GetAudioLanguage(ULONG stream, LCID *language) = 0;
    virtual HRESULT WINAPI GetSubpictureLanguage(ULONG stream, LCID *language) = 0;
    virtual HRESULT WINAPI GetTitleAttributes(ULONG index, void *menu, void *title) = 0;
    virtual HRESULT WINAPI GetVMGAttributes(void *attr) = 0;
    virtual HRESULT WINAPI GetVideoAttributes(void *attr) = 0;
    virtual HRESULT WINAPI GetAudioAttributes(ULONG stream, void *attr) = 0;
    virtual HRESULT WINAPI GetKaraokeAttributes(ULONG stream, void *attr) = 0;
    virtual HRESULT WINAPI GetSubpictureAttributes(ULONG stream, void *attr) = 0;
    virtual HRESULT WINAPI GetCurrentVolumeInfo(ULONG *volume_count, ULONG *current, DWORD *side, ULONG *title_count) = 0;
    virtual HRESULT WINAPI GetDVDTextNumberOfLanguages(ULONG *count) = 0;
    virtual HRESULT WINAPI GetDVDTextLanguageInfo(ULONG index, ULONG *string_count, LCID *language, DWORD *character_set) = 0;
    virtual HRESULT WINAPI GetDVDTextStringAsNative(ULONG lang_index, ULONG string_index, BYTE *string, ULONG size, ULONG *ret_size, DWORD *type) = 0;
    virtual HRESULT WINAPI GetDVDTextStringAsUnicode(ULONG lang_index, ULONG string_index, WCHAR *string, ULONG size, ULONG *ret_size, DWORD *type) = 0;
    virtual HRESULT WINAPI GetPlayerParentalLevel(ULONG *level, BYTE country_code[2]) = 0;
    virtual HRESULT WINAPI GetNumberOfChapters(ULONG title, ULONG *count) = 0;
    virtual HRESULT WINAPI GetTitleParentalLevels(ULONG title, ULONG *levels) = 0;
    virtual HRESULT WINAPI GetDVDDirectory(WCHAR *path, ULONG size, ULONG *ret_size) = 0;
    virtual HRESULT WINAPI IsAudioStreamEnabled(ULONG stream, BOOL *enable) = 0;
    virtual HRESULT WINAPI GetDiscID(const WCHAR *path, ULONGLONG *id) = 0;
    virtual HRESULT WINAPI GetState(tt::IUnknown **state) = 0;
    virtual HRESULT WINAPI GetMenuLanguages(LCID *languages, ULONG count, ULONG *ret_count) = 0;
    virtual HRESULT WINAPI GetButtonAtPosition(POINT point, ULONG *button) = 0;
    virtual HRESULT WINAPI GetCmdFromEvent(LONG_PTR param, tt::IUnknown **cmd) = 0;
    virtual HRESULT WINAPI GetDefaultMenuLanguage(LCID *language) = 0;
    virtual HRESULT WINAPI GetDefaultAudioLanguage(LCID *language, DWORD *extension) = 0;
    virtual HRESULT WINAPI SelectDefaultSubpictureLanguage(LCID *language, DWORD *extension) = 0;
    virtual HRESULT WINAPI GetDecoderCaps(DVD_DECODER_CAPS_ *caps) = 0;
    virtual HRESULT WINAPI GetButtonRect(ULONG button, RECT *rect) = 0;
    virtual HRESULT WINAPI IsSubpictureStreamEnabled(ULONG stream, BOOL *enable) = 0;
};
struct IDvdGraphBuilder_ : tt::IUnknown {
    virtual HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **graph) = 0;
    virtual HRESULT WINAPI GetDvdInterface(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI RenderDvdVideoVolume(const WCHAR *path, DWORD flags, AM_DVD_RENDERSTATUS_ *status) = 0;
};

/* qedit: IAMTimeline & IMediaDet */
struct IAMTimelineObj_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStartStop(REFERENCE_TIME *start, REFERENCE_TIME *stop) = 0;
    virtual HRESULT WINAPI GetStartStop2(double *start, double *stop) = 0;
    virtual HRESULT WINAPI FixTimes(REFERENCE_TIME *start, REFERENCE_TIME *stop) = 0;
    virtual HRESULT WINAPI FixTimes2(double *start, double *stop) = 0;
    virtual HRESULT WINAPI SetStartStop(REFERENCE_TIME start, REFERENCE_TIME stop) = 0;
    virtual HRESULT WINAPI SetStartStop2(double start, double stop) = 0;
    virtual HRESULT WINAPI GetPropertySetter(tt::IUnknown **setter) = 0;
    virtual HRESULT WINAPI SetPropertySetter(tt::IUnknown *setter) = 0;
    virtual HRESULT WINAPI GetSubObject(tt::IUnknown **obj) = 0;
    virtual HRESULT WINAPI SetSubObject(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI SetSubObjectGUID(GUID guid) = 0;
    virtual HRESULT WINAPI SetSubObjectGUIDB(BSTR guidb) = 0;
    virtual HRESULT WINAPI GetSubObjectGUID(GUID *guid) = 0;
    virtual HRESULT WINAPI GetSubObjectGUIDB(BSTR *guidb) = 0;
    virtual HRESULT WINAPI GetSubObjectLoaded(BOOL *loaded) = 0;
    virtual HRESULT WINAPI GetTimelineType(DWORD *type) = 0;
    virtual HRESULT WINAPI SetTimelineType(DWORD type) = 0;
    virtual HRESULT WINAPI GetUserID(LONG *id) = 0;
    virtual HRESULT WINAPI SetUserID(LONG id) = 0;
    virtual HRESULT WINAPI GetGenID(GUID *guid) = 0;
    virtual HRESULT WINAPI GetUserName(BSTR *name) = 0;
    virtual HRESULT WINAPI SetUserName(BSTR name) = 0;
    virtual HRESULT WINAPI GetUserData(BYTE *data, LONG *size) = 0;
    virtual HRESULT WINAPI SetUserData(BYTE *data, LONG size) = 0;
    virtual HRESULT WINAPI GetMuted(BOOL *muted) = 0;
    virtual HRESULT WINAPI SetMuted(BOOL muted) = 0;
    virtual HRESULT WINAPI GetLocked(BOOL *locked) = 0;
    virtual HRESULT WINAPI SetLocked(BOOL locked) = 0;
    virtual HRESULT WINAPI GetDirtyRange(REFERENCE_TIME *start, REFERENCE_TIME *stop) = 0;
    virtual HRESULT WINAPI GetDirtyRange2(double *start, double *stop) = 0;
    virtual HRESULT WINAPI SetDirtyRange(REFERENCE_TIME start, REFERENCE_TIME stop) = 0;
    virtual HRESULT WINAPI SetDirtyRange2(double start, double stop) = 0;
    virtual HRESULT WINAPI ClearDirty() = 0;
    virtual HRESULT WINAPI Remove() = 0;
    virtual HRESULT WINAPI RemoveAll() = 0;
    virtual HRESULT WINAPI GetTimelineNoRef(void **timeline) = 0;
    virtual HRESULT WINAPI GetGroupIBelongTo(void **group) = 0;
    virtual HRESULT WINAPI GetEmbedDepth(LONG *depth) = 0;
};
struct IAMTimeline_;
struct IAMTimelineGroup_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTimeline(IAMTimeline_ *timeline) = 0;
    virtual HRESULT WINAPI GetTimeline(IAMTimeline_ **timeline) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *priority) = 0;
    virtual HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE *a) = 0;
    virtual HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *a) = 0;
    virtual HRESULT WINAPI SetOutputFPS(double fps) = 0;
    virtual HRESULT WINAPI GetOutputFPS(double *fps) = 0;
    virtual HRESULT WINAPI SetGroupName(BSTR name) = 0;
    virtual HRESULT WINAPI GetGroupName(BSTR *name) = 0;
    virtual HRESULT WINAPI SetPreviewMode(BOOL preview) = 0;
    virtual HRESULT WINAPI GetPreviewMode(BOOL *preview) = 0;
    virtual HRESULT WINAPI SetMediaTypeForVB(LONG type) = 0;
    virtual HRESULT WINAPI GetOutputBuffering(int *buffer) = 0;
    virtual HRESULT WINAPI SetOutputBuffering(int buffer) = 0;
    virtual HRESULT WINAPI SetSmartRecompressFormat(LONG *format) = 0;
    virtual HRESULT WINAPI GetSmartRecompressFormat(LONG **format) = 0;
    virtual HRESULT WINAPI IsSmartRecompressFormatSet(BOOL *set) = 0;
    virtual HRESULT WINAPI IsRecompressFormatDirty(BOOL *dirty) = 0;
    virtual HRESULT WINAPI ClearRecompressFormatDirty() = 0;
    virtual HRESULT WINAPI SetRecompFormatFromSource(tt::IUnknown *source) = 0;
};
struct IAMTimeline_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateEmptyNode(IAMTimelineObj_ **obj, DWORD type) = 0;
    virtual HRESULT WINAPI AddGroup(IAMTimelineObj_ *group) = 0;
    virtual HRESULT WINAPI RemGroupFromList(IAMTimelineObj_ *group) = 0;
    virtual HRESULT WINAPI GetGroup(IAMTimelineObj_ **group, LONG index) = 0;
    virtual HRESULT WINAPI GetGroupCount(LONG *count) = 0;
    virtual HRESULT WINAPI ClearAllGroups() = 0;
    virtual HRESULT WINAPI GetInsertMode(LONG *mode) = 0;
    virtual HRESULT WINAPI SetInsertMode(LONG mode) = 0;
    virtual HRESULT WINAPI EnableTransitions(BOOL enabled) = 0;
    virtual HRESULT WINAPI TransitionsEnabled(BOOL *enabled) = 0;
    virtual HRESULT WINAPI EnableEffects(BOOL enabled) = 0;
    virtual HRESULT WINAPI EffectsEnabled(BOOL *enabled) = 0;
    virtual HRESULT WINAPI SetInterestRange(REFERENCE_TIME start, REFERENCE_TIME stop) = 0;
    virtual HRESULT WINAPI GetDuration(REFERENCE_TIME *duration) = 0;
    virtual HRESULT WINAPI GetDuration2(double *duration) = 0;
    virtual HRESULT WINAPI SetDefaultFPS(double fps) = 0;
    virtual HRESULT WINAPI GetDefaultFPS(double *fps) = 0;
    virtual HRESULT WINAPI IsDirty(BOOL *dirty) = 0;
    virtual HRESULT WINAPI GetDirtyRange(REFERENCE_TIME *start, REFERENCE_TIME *stop) = 0;
    virtual HRESULT WINAPI GetCountOfType(LONG group, LONG *value, LONG *value_with_comps, DWORD type) = 0;
    virtual HRESULT WINAPI ValidateSourceNames(LONG flags, tt::IUnknown *override_loc, LONG_PTR notify_event) = 0;
    virtual HRESULT WINAPI SetDefaultTransition(GUID *guid) = 0;
    virtual HRESULT WINAPI GetDefaultTransition(GUID *guid) = 0;
    virtual HRESULT WINAPI SetDefaultEffect(GUID *guid) = 0;
    virtual HRESULT WINAPI GetDefaultEffect(GUID *guid) = 0;
    virtual HRESULT WINAPI SetDefaultTransitionB(BSTR guidb) = 0;
    virtual HRESULT WINAPI GetDefaultTransitionB(BSTR *guidb) = 0;
    virtual HRESULT WINAPI SetDefaultEffectB(BSTR guidb) = 0;
    virtual HRESULT WINAPI GetDefaultEffectB(BSTR *guidb) = 0;
};
struct IMediaDet_ : tt::IUnknown {
    virtual HRESULT WINAPI get_Filter(tt::IUnknown **pVal) = 0;
    virtual HRESULT WINAPI put_Filter(tt::IUnknown *newVal) = 0;
    virtual HRESULT WINAPI get_OutputStreams(LONG *pVal) = 0;
    virtual HRESULT WINAPI get_CurrentStream(LONG *pVal) = 0;
    virtual HRESULT WINAPI put_CurrentStream(LONG newVal) = 0;
    virtual HRESULT WINAPI get_StreamType(GUID *pVal) = 0;
    virtual HRESULT WINAPI get_StreamTypeB(BSTR *pVal) = 0;
    virtual HRESULT WINAPI get_StreamLength(double *pVal) = 0;
    virtual HRESULT WINAPI get_Filename(BSTR *pVal) = 0;
    virtual HRESULT WINAPI put_Filename(BSTR newVal) = 0;
    virtual HRESULT WINAPI GetBitmapBits(double StreamTime, LONG *pBufferSize, char *pBuffer, LONG Width, LONG Height) = 0;
    virtual HRESULT WINAPI WriteBitmapBits(double StreamTime, LONG Width, LONG Height, BSTR Filename) = 0;
    virtual HRESULT WINAPI get_StreamMediaType(AM_MEDIA_TYPE *pVal) = 0;
    virtual HRESULT WINAPI GetSampleGrabber(tt::IUnknown **ppVal) = 0;
    virtual HRESULT WINAPI get_FrameRate(double *pVal) = 0;
    virtual HRESULT WINAPI EnterBitmapGrabMode(double SeekTime) = 0;
};

/* vidreszr: IMediaObject & IWMResizerProps */
struct IMediaBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetLength(DWORD cbLength) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *pcbMaxLength) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **ppBuffer, DWORD *pcbLength) = 0;
};
struct DMO_OUTPUT_DATA_BUFFER_ {
    IMediaBuffer_ *pBuffer;
    DWORD dwStatus;
    REFERENCE_TIME rtTimestamp, rtTimelength;
};
struct IMediaObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *pcInputStreams, DWORD *pcOutputStreams) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD dwInputStreamIndex, DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD dwOutputStreamIndex, DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI GetInputType(DWORD dwInputStreamIndex, DWORD dwTypeIndex, AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI GetOutputType(DWORD dwOutputStreamIndex, DWORD dwTypeIndex, AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD dwInputStreamIndex, const AM_MEDIA_TYPE *pmt, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD dwOutputStreamIndex, const AM_MEDIA_TYPE *pmt, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD dwInputStreamIndex, AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD dwOutputStreamIndex, AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI GetInputSizeInfo(DWORD dwInputStreamIndex, DWORD *pcbSize, DWORD *pcbMaxLookahead, DWORD *pcbAlignment) = 0;
    virtual HRESULT WINAPI GetOutputSizeInfo(DWORD dwOutputStreamIndex, DWORD *pcbSize, DWORD *pcbAlignment) = 0;
    virtual HRESULT WINAPI GetInputMaxLatency(DWORD dwInputStreamIndex, REFERENCE_TIME *prtMaxLatency) = 0;
    virtual HRESULT WINAPI SetInputMaxLatency(DWORD dwInputStreamIndex, REFERENCE_TIME rtMaxLatency) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Discontinuity(DWORD dwInputStreamIndex) = 0;
    virtual HRESULT WINAPI AllocateStreamingResources() = 0;
    virtual HRESULT WINAPI FreeStreamingResources() = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD dwInputStreamIndex, DWORD *dwFlags) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD dwInputStreamIndex, IMediaBuffer_ *pBuffer, DWORD dwFlags, REFERENCE_TIME rtTimestamp, REFERENCE_TIME rtTimelength) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD dwFlags, DWORD cOutputBufferCount, DMO_OUTPUT_DATA_BUFFER_ *pOutputBuffers, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI Lock(LONG bLock) = 0;
};
struct IWMResizerProps_ : tt::IUnknown {
    virtual HRESULT WINAPI SetResizerQuality(LONG lquality) = 0;
    virtual HRESULT WINAPI SetInterlaceMode(LONG lmode) = 0;
    virtual HRESULT WINAPI SetClipRegion(LONG lClipOriXSrc, LONG lClipOriYSrc, LONG lClipWidthSrc, LONG lClipHeightSrc) = 0;
    virtual HRESULT WINAPI SetFullCropRegion(LONG lClipOriXSrc, LONG lClipOriYSrc, LONG lClipWidthSrc, LONG lClipHeightSrc,
                                             LONG lClipOriXDst, LONG lClipOriYDst, LONG lClipWidthDst, LONG lClipHeightDst) = 0;
    virtual HRESULT WINAPI GetFullCropRegion(LONG *lClipOriXSrc, LONG *lClipOriYSrc, LONG *lClipWidthSrc, LONG *lClipHeightSrc,
                                             LONG *lClipOriXDst, LONG *lClipOriYDst, LONG *lClipWidthDst, LONG *lClipHeightDst) = 0;
};

/* wmp: IWMPCore / IWMPCore2 / IWMPCore3 / IWMPPlayer / IWMPPlayer4 / IOleObject */
struct IWMPCore_ : IDispatch {
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI get_URL(BSTR *pbstrURL) = 0;
    virtual HRESULT WINAPI put_URL(BSTR pbstrURL) = 0;
    virtual HRESULT WINAPI get_openState(LONG *pwmpos) = 0;
    virtual HRESULT WINAPI get_playState(LONG *pwmpps) = 0;
    virtual HRESULT WINAPI get_controls(IDispatch **ppControl) = 0;
    virtual HRESULT WINAPI get_settings(IDispatch **ppSettings) = 0;
    virtual HRESULT WINAPI get_currentMedia(IDispatch **ppMedia) = 0;
    virtual HRESULT WINAPI put_currentMedia(IDispatch *ppMedia) = 0;
    virtual HRESULT WINAPI get_mediaCollection(IDispatch **ppMediaCollection) = 0;
    virtual HRESULT WINAPI get_playlistCollection(IDispatch **ppPlaylistCollection) = 0;
    virtual HRESULT WINAPI get_versionInfo(BSTR *pbstrVersionInfo) = 0;
    virtual HRESULT WINAPI launchURL(BSTR bstrURL) = 0;
    virtual HRESULT WINAPI get_network(IDispatch **ppQNI) = 0;
    virtual HRESULT WINAPI get_currentPlaylist(IDispatch **ppPL) = 0;
    virtual HRESULT WINAPI put_currentPlaylist(IDispatch *ppPL) = 0;
    virtual HRESULT WINAPI get_cdromCollection(IDispatch **ppCdromCollection) = 0;
    virtual HRESULT WINAPI get_closedCaption(IDispatch **ppClosedCaption) = 0;
    virtual HRESULT WINAPI get_isOnline(VARIANT_BOOL *pfOnline) = 0;
    virtual HRESULT WINAPI get_Error(IDispatch **ppError) = 0;
    virtual HRESULT WINAPI get_status(BSTR *pbstrStatus) = 0;
};
struct IWMPCore2_ : IWMPCore_ {
    virtual HRESULT WINAPI get_dvd(IDispatch **ppDVD) = 0;
};
struct IWMPCore3_ : IWMPCore2_ {
    virtual HRESULT WINAPI newPlaylist(BSTR bstrName, BSTR bstrURL, IDispatch **ppPlaylist) = 0;
    virtual HRESULT WINAPI newMedia(BSTR bstrURL, IDispatch **ppMedia) = 0;
};
struct IWMPPlayer4_ : IWMPCore3_ {
    virtual HRESULT WINAPI get_enabled(VARIANT_BOOL *pbEnabled) = 0;
    virtual HRESULT WINAPI put_enabled(VARIANT_BOOL pbEnabled) = 0;
    virtual HRESULT WINAPI get_fullScreen(VARIANT_BOOL *pbFullScreen) = 0;
    virtual HRESULT WINAPI put_fullScreen(VARIANT_BOOL pbFullScreen) = 0;
    virtual HRESULT WINAPI get_enableContextMenu(VARIANT_BOOL *pbEnableContextMenu) = 0;
    virtual HRESULT WINAPI put_enableContextMenu(VARIANT_BOOL pbEnableContextMenu) = 0;
    virtual HRESULT WINAPI put_uiMode(BSTR pbstrMode) = 0;
    virtual HRESULT WINAPI get_uiMode(BSTR *pbstrMode) = 0;
    virtual HRESULT WINAPI get_stretchToFit(VARIANT_BOOL *pbEnabled) = 0;
    virtual HRESULT WINAPI put_stretchToFit(VARIANT_BOOL pbEnabled) = 0;
    virtual HRESULT WINAPI get_windowlessVideo(VARIANT_BOOL *pbEnabled) = 0;
    virtual HRESULT WINAPI put_windowlessVideo(VARIANT_BOOL pbEnabled) = 0;
    virtual HRESULT WINAPI get_isRemote(VARIANT_BOOL *pvarfIsRemote) = 0;
    virtual HRESULT WINAPI get_playerApplication(IDispatch **ppIWMPPlayerApplication) = 0;
    virtual HRESULT WINAPI openPlayer(BSTR bstrURL) = 0;
};
struct IWMPPlayer_ : IWMPCore_ {
    virtual HRESULT WINAPI get_enabled(VARIANT_BOOL *pbEnabled) = 0;
    virtual HRESULT WINAPI put_enabled(VARIANT_BOOL pbEnabled) = 0;
    virtual HRESULT WINAPI get_fullScreen(VARIANT_BOOL *pbFullScreen) = 0;
    virtual HRESULT WINAPI put_fullScreen(VARIANT_BOOL pbFullScreen) = 0;
    virtual HRESULT WINAPI get_enableContextMenu(VARIANT_BOOL *pbEnableContextMenu) = 0;
    virtual HRESULT WINAPI put_enableContextMenu(VARIANT_BOOL pbEnableContextMenu) = 0;
    virtual HRESULT WINAPI put_uiMode(BSTR pbstrMode) = 0;
    virtual HRESULT WINAPI get_uiMode(BSTR *pbstrMode) = 0;
};

struct IWMPMedia_;
struct IWMPPlaylist_ : IDispatch {
    virtual HRESULT WINAPI get_count(LONG *plCount) = 0;
    virtual HRESULT WINAPI get_name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI put_name(BSTR pbstrName) = 0;
    virtual HRESULT WINAPI get_attributeCount(LONG *plCount) = 0;
    virtual HRESULT WINAPI get_attributeName(LONG lIndex, BSTR *pbstrAttributeName) = 0;
    virtual HRESULT WINAPI get_item(LONG lIndex, IWMPMedia_ **ppIWMPMedia) = 0;
    virtual HRESULT WINAPI getItemInfo(BSTR bstrName, BSTR *pbstrVal) = 0;
    virtual HRESULT WINAPI setItemInfo(BSTR bstrName, BSTR bstrValue) = 0;
    virtual HRESULT WINAPI get_isIdentical(IWMPPlaylist_ *pIWMPPlaylist, VARIANT_BOOL *pvbool) = 0;
    virtual HRESULT WINAPI clear() = 0;
    virtual HRESULT WINAPI insertItem(LONG lIndex, IWMPMedia_ *pIWMPMedia) = 0;
    virtual HRESULT WINAPI appendItem(IWMPMedia_ *pIWMPMedia) = 0;
    virtual HRESULT WINAPI removeItem(IWMPMedia_ *pIWMPMedia) = 0;
    virtual HRESULT WINAPI moveItem(LONG lIndexOld, LONG lIndexNew) = 0;
};

struct IWMPMedia_ : IDispatch {
    virtual HRESULT WINAPI get_isIdentical(IWMPMedia_ *pIWMPMedia, VARIANT_BOOL *pvbool) = 0;
    virtual HRESULT WINAPI get_sourceURL(BSTR *pbstrSourceURL) = 0;
    virtual HRESULT WINAPI get_name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI put_name(BSTR pbstrName) = 0;
    virtual HRESULT WINAPI get_imageSourceWidth(LONG *pWidth) = 0;
    virtual HRESULT WINAPI get_imageSourceHeight(LONG *pHeight) = 0;
    virtual HRESULT WINAPI get_markerCount(LONG *pMarkerCount) = 0;
    virtual HRESULT WINAPI getMarkerTime(LONG MarkerNum, double *pMarkerTime) = 0;
    virtual HRESULT WINAPI getMarkerName(LONG MarkerNum, BSTR *pbstrMarkerName) = 0;
    virtual HRESULT WINAPI get_duration(double *pDuration) = 0;
    virtual HRESULT WINAPI get_durationString(BSTR *pbstrDuration) = 0;
    virtual HRESULT WINAPI get_attributeCount(LONG *plCount) = 0;
    virtual HRESULT WINAPI getAttributeName(LONG lIndex, BSTR *pbstrItemName) = 0;
    virtual HRESULT WINAPI getItemInfo(BSTR bstrItemName, BSTR *pbstrVal) = 0;
    virtual HRESULT WINAPI setItemInfo(BSTR bstrItemName, BSTR bstrVal) = 0;
    virtual HRESULT WINAPI getItemInfoByAtom(LONG lAtom, BSTR *pbstrVal) = 0;
    virtual HRESULT WINAPI isMemberOf(IWMPPlaylist_ *pPlaylist, VARIANT_BOOL *pvarfIsMemberOf) = 0;
    virtual HRESULT WINAPI isReadOnlyItem(BSTR bstrItemName, VARIANT_BOOL *pvarfIsReadOnly) = 0;
};

struct IWMPControls_ : IDispatch {
    virtual HRESULT WINAPI get_isAvailable(BSTR bstrItem, VARIANT_BOOL *pIsAvailable) = 0;
    virtual HRESULT WINAPI play() = 0;
    virtual HRESULT WINAPI stop() = 0;
    virtual HRESULT WINAPI pause() = 0;
    virtual HRESULT WINAPI fastForward() = 0;
    virtual HRESULT WINAPI fastReverse() = 0;
    virtual HRESULT WINAPI get_currentPosition(double *pdCurrentPosition) = 0;
    virtual HRESULT WINAPI put_currentPosition(double pdCurrentPosition) = 0;
    virtual HRESULT WINAPI get_currentPositionString(BSTR *pbstrCurrentPosition) = 0;
    virtual HRESULT WINAPI next() = 0;
    virtual HRESULT WINAPI previous() = 0;
    virtual HRESULT WINAPI get_currentItem(IWMPMedia_ **ppIWMPMedia) = 0;
    virtual HRESULT WINAPI put_currentItem(IWMPMedia_ *ppIWMPMedia) = 0;
    virtual HRESULT WINAPI get_currentMarker(LONG *plMarker) = 0;
    virtual HRESULT WINAPI put_currentMarker(LONG plMarker) = 0;
    virtual HRESULT WINAPI playItem(IWMPMedia_ *pIWMPMedia) = 0;
};

struct IWMPSettings_ : IDispatch {
    virtual HRESULT WINAPI get_isAvailable(BSTR bstrItem, VARIANT_BOOL *pIsAvailable) = 0;
    virtual HRESULT WINAPI get_autoStart(VARIANT_BOOL *pfAutoStart) = 0;
    virtual HRESULT WINAPI put_autoStart(VARIANT_BOOL pfAutoStart) = 0;
    virtual HRESULT WINAPI get_baseURL(BSTR *pbstrBaseURL) = 0;
    virtual HRESULT WINAPI put_baseURL(BSTR pbstrBaseURL) = 0;
    virtual HRESULT WINAPI get_defaultFrame(BSTR *pbstrDefaultFrame) = 0;
    virtual HRESULT WINAPI put_defaultFrame(BSTR pbstrDefaultFrame) = 0;
    virtual HRESULT WINAPI get_invokeURLs(VARIANT_BOOL *pfInvokeURLs) = 0;
    virtual HRESULT WINAPI put_invokeURLs(VARIANT_BOOL pfInvokeURLs) = 0;
    virtual HRESULT WINAPI get_mute(VARIANT_BOOL *pfMute) = 0;
    virtual HRESULT WINAPI put_mute(VARIANT_BOOL pfMute) = 0;
    virtual HRESULT WINAPI get_playCount(LONG *plCount) = 0;
    virtual HRESULT WINAPI put_playCount(LONG plCount) = 0;
    virtual HRESULT WINAPI get_rate(double *pdRate) = 0;
    virtual HRESULT WINAPI put_rate(double pdRate) = 0;
    virtual HRESULT WINAPI get_balance(LONG *plBalance) = 0;
    virtual HRESULT WINAPI put_balance(LONG plBalance) = 0;
    virtual HRESULT WINAPI get_volume(LONG *plVolume) = 0;
    virtual HRESULT WINAPI put_volume(LONG plVolume) = 0;
    virtual HRESULT WINAPI getMode(BSTR bstrMode, VARIANT_BOOL *pvarfMode) = 0;
    virtual HRESULT WINAPI setMode(BSTR bstrMode, VARIANT_BOOL varfMode) = 0;
    virtual HRESULT WINAPI get_enableErrorDialogs(VARIANT_BOOL *pfEnableErrorDialogs) = 0;
    virtual HRESULT WINAPI put_enableErrorDialogs(VARIANT_BOOL pfEnableErrorDialogs) = 0;
};

struct IWMPNetwork_ : IDispatch {
    virtual HRESULT WINAPI get_bandWidth(LONG *plBandwidth) = 0;
    virtual HRESULT WINAPI get_recoveredPackets(LONG *plRecoveredPackets) = 0;
    virtual HRESULT WINAPI get_sourceProtocol(BSTR *pbstrSourceProtocol) = 0;
    virtual HRESULT WINAPI get_receivedPackets(LONG *plReceivedPackets) = 0;
    virtual HRESULT WINAPI get_lostPackets(LONG *plLostPackets) = 0;
    virtual HRESULT WINAPI get_receptionQuality(LONG *plReceptionQuality) = 0;
    virtual HRESULT WINAPI get_bufferingCount(LONG *plBufferingCount) = 0;
    virtual HRESULT WINAPI get_bufferingProgress(LONG *plBufferingProgress) = 0;
    virtual HRESULT WINAPI get_bufferingTime(LONG *plBufferingTime) = 0;
    virtual HRESULT WINAPI put_bufferingTime(LONG plBufferingTime) = 0;
    virtual HRESULT WINAPI get_frameRate(LONG *plFrameRate) = 0;
    virtual HRESULT WINAPI get_maxBitRate(LONG *plBitRate) = 0;
    virtual HRESULT WINAPI get_bitRate(LONG *plBitRate) = 0;
    virtual HRESULT WINAPI getProxySettings(BSTR bstrProtocol, LONG *plProxySetting) = 0;
    virtual HRESULT WINAPI setProxySettings(BSTR bstrProtocol, LONG lProxySetting) = 0;
    virtual HRESULT WINAPI getProxyName(BSTR bstrProtocol, BSTR *pbstrProxyName) = 0;
    virtual HRESULT WINAPI setProxyName(BSTR bstrProtocol, BSTR pbstrProxyName) = 0;
    virtual HRESULT WINAPI getProxyPort(BSTR bstrProtocol, LONG *lProxyPort) = 0;
    virtual HRESULT WINAPI setProxyPort(BSTR bstrProtocol, LONG lProxyPort) = 0;
    virtual HRESULT WINAPI getProxyExceptionList(BSTR bstrProtocol, BSTR *pbstrExceptionList) = 0;
    virtual HRESULT WINAPI setProxyExceptionList(BSTR bstrProtocol, BSTR pbstrExceptionList) = 0;
    virtual HRESULT WINAPI getProxyBypassForLocal(BSTR bstrProtocol, VARIANT_BOOL *pfBypassForLocal) = 0;
    virtual HRESULT WINAPI setProxyBypassForLocal(BSTR bstrProtocol, VARIANT_BOOL fBypassForLocal) = 0;
    virtual HRESULT WINAPI get_maxBandwidth(LONG *lMaxBandwidth) = 0;
    virtual HRESULT WINAPI put_maxBandwidth(LONG lMaxBandwidth) = 0;
    virtual HRESULT WINAPI get_downloadProgress(LONG *plDownloadProgress) = 0;
    virtual HRESULT WINAPI get_encodedFrameRate(LONG *plFrameRate) = 0;
    virtual HRESULT WINAPI get_framesSkipped(LONG *plFrames) = 0;
};

struct IProvideClassInfo_wmp : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) = 0;
};
struct IProvideClassInfo2_wmp : IProvideClassInfo_wmp {
    virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
};
struct IConnectionPointContainer_wmp;
struct IConnectionPoint_wmp : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_wmp **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};
struct IConnectionPointContainer_wmp : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_wmp **ppCP) = 0;
};
struct IPersistStreamInit_wmp : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};
struct IOleWindow_wmp : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};
struct IOleInPlaceObject_wmp : IOleWindow_wmp {
    virtual HRESULT WINAPI InPlaceDeactivate() = 0;
    virtual HRESULT WINAPI UIDeactivate() = 0;
    virtual HRESULT WINAPI SetObjectRects(const RECT *lprcPosRect, const RECT *lprcClipRect) = 0;
    virtual HRESULT WINAPI ReactivateAndUndo() = 0;
};
struct IOleInPlaceObjectWindowless_wmp : IOleInPlaceObject_wmp {
    virtual HRESULT WINAPI OnWindowMessage(UINT msg, WPARAM wParam, LPARAM lParam, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI GetDropTarget(void **ppDropTarget) = 0;
};
struct IOleClientSite_wmp : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(void **ppContainer) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL fShow) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};
struct IOleControlSite_wmp : tt::IUnknown {
    virtual HRESULT WINAPI OnControlInfoChanged() = 0;
    virtual HRESULT WINAPI LockInPlaceActive(BOOL fLock) = 0;
    virtual HRESULT WINAPI GetExtendedControl(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI TransformCoords(void *pPtlHimetric, void *pPtfContainer, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(void *pMsg, DWORD grfModifiers) = 0;
    virtual HRESULT WINAPI OnFocus(BOOL fGotFocus) = 0;
    virtual HRESULT WINAPI ShowPropertyFrame() = 0;
};
struct IOleInPlaceSite_wmp : IOleWindow_wmp {
    virtual HRESULT WINAPI CanInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnUIActivate() = 0;
    virtual HRESULT WINAPI GetWindowContext(void **ppFrame, void **ppDoc, RECT *lprcPosRect, RECT *lprcClipRect, void *lpFrameInfo) = 0;
    virtual HRESULT WINAPI Scroll(SIZE scrollExtant) = 0;
    virtual HRESULT WINAPI OnUIDeactivate(BOOL fUndoable) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivate() = 0;
    virtual HRESULT WINAPI DiscardUndoState() = 0;
    virtual HRESULT WINAPI DeactivateAndUndo() = 0;
    virtual HRESULT WINAPI OnPosRectChange(const RECT *lprcPosRect) = 0;
};
struct IOleInPlaceSiteEx_wmp : IOleInPlaceSite_wmp {
    virtual HRESULT WINAPI OnInPlaceActivateEx(BOOL *pfNoRedraw, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivateEx(BOOL fNoRedraw) = 0;
    virtual HRESULT WINAPI RequestUIActivate() = 0;
};
struct IOleInPlaceSiteWindowless_wmp : IOleInPlaceSiteEx_wmp {
    virtual HRESULT WINAPI CanWindowlessActivate() = 0;
};
struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *site) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **site) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI InitFromData(void *, BOOL, DWORD) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD, void **) = 0;
    virtual HRESULT WINAPI DoVerb(LONG, void *, void *, LONG, HWND, const void *) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD, WCHAR **) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI Advise(void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD aspect, DWORD *status) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *) = 0;
};

/* AllocPresenter (VMR7 default allocator-presenter) */
struct IVMRSurfaceAllocator_ : tt::IUnknown {
    virtual HRESULT WINAPI AllocateSurface(DWORD_PTR dwUserID, void *lpAllocInfo, DWORD *lpdwActualBuffers, void **lplpSurface) = 0;
    virtual HRESULT WINAPI FreeSurface(DWORD_PTR dwID) = 0;
    virtual HRESULT WINAPI PrepareSurface(DWORD_PTR dwUserID, void *lpSurface, DWORD dwSurfaceFlags) = 0;
    virtual HRESULT WINAPI AdviseNotify(tt::IUnknown *lpIVMRSurfAllocNotify) = 0;
};
struct IVMRImagePresenter_ : tt::IUnknown {
    virtual HRESULT WINAPI StartPresenting(DWORD_PTR dwUserID) = 0;
    virtual HRESULT WINAPI StopPresenting(DWORD_PTR dwUserID) = 0;
    virtual HRESULT WINAPI PresentImage(DWORD_PTR dwUserID, void *lpPresInfo) = 0;
};

/* ================================================================== Shared Filter Registry (for devenum + FilterMapper) */

struct FilterPinReg {
    std::u16string name;
    bool is_output = false;
    bool is_renderer = false;
};
struct FilterRegEntry {
    GUID clsid;
    GUID category;
    std::u16string name;
    DWORD merit;
    bool has_input;
    bool has_output;
    bool is_renderer;
    GUID in_major;
    GUID in_sub;
    GUID out_major;
    GUID out_sub;
    bool legacy = false;
    std::vector<FilterPinReg> reg_pins;
};

static pthread_mutex_t g_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<FilterRegEntry> g_reg_filters;
static bool g_reg_seeded = false;

static void seed_builtin_filters_locked()
{
    if (g_reg_seeded) return;
    g_reg_seeded = true;
    auto add = [](const GUID &clsid, const GUID &cat, const char16_t *name, DWORD merit,
                  bool in, const GUID &inm, const GUID &ins, bool rend, bool out, const GUID &outm, const GUID &outs) {
        g_reg_filters.push_back({ clsid, cat, name, merit, in, out, rend, inm, ins, outm, outs });
    };
    const GUID &L = CLSID_LegacyAmFilterCategory;
    const GUID &N = GUID_NULL_;
    add(CLSID_AsyncReader,          L, u"File Source (Async.)",   0x400000, false, N, N, false, true,  MEDIATYPE_Stream, N);
    add(CLSID_VideoRenderer,        L, u"Video Renderer",         0x800000, true,  MEDIATYPE_Video, N, true,  false, N, N);
    add(CLSID_VideoRendererDefault, L, u"Video Renderer",         0x800000, true,  MEDIATYPE_Video, N, true,  false, N, N);
    add(CLSID_VideoMixingRenderer,  L, u"Video Mixing Renderer",  0x400000, true,  MEDIATYPE_Video, N, true,  false, N, N);
    add(CLSID_VideoMixingRenderer9, L, u"Video Mixing Renderer 9",0x200000, true,  MEDIATYPE_Video, N, true,  false, N, N);
    add(CLSID_EnhancedVideoRenderer,L, u"Enhanced Video Renderer",0x200000, true,  MEDIATYPE_Video, N, true,  false, N, N);
    add(CLSID_DSoundRender,         L, u"DirectSound Audio Renderer", 0x800000, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, true, false, N, N);
    add(CLSID_AudioRender,          L, u"Audio Renderer (WaveOut)",   0x400000, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, true, false, N, N);
    add(CLSID_NullRenderer,         L, u"Null Renderer",          0x200000, true,  N, N, true,  false, N, N);
    add(CLSID_SampleGrabber,        L, u"SampleGrabber",          0x200000, true,  N, N, false, true,  N, N);
    add(CLSID_AviSplitter,          L, u"AVI Splitter",           0x600000, true,  MEDIATYPE_Stream, MEDIASUBTYPE_Avi, false, true, MEDIATYPE_Video, N);
    add(CLSID_MPEG1Splitter,        L, u"MPEG-I Stream Splitter", 0x600000, true,  MEDIATYPE_Stream, MEDIASUBTYPE_MPEG1System, false, true, MEDIATYPE_Video, N);
    add(CLSID_WAVEParser,           L, u"Wave Parser",            0x400000, true,  MEDIATYPE_Stream, MEDIASUBTYPE_WAVE, false, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM);
    add(CLSID_AVIDec,               L, u"AVI Decompressor",       0x600000, true,  MEDIATYPE_Video, N, false, true, MEDIATYPE_Video, MEDIASUBTYPE_RGB32);
    add(CLSID_AVICo,                L, u"AVI Compressor",         0x200000, true,  MEDIATYPE_Video, N, false, true, MEDIATYPE_Video, N);
    add(CLSID_Colour,               L, u"Color Space Converter",  0x400001, true,  MEDIATYPE_Video, N, false, true, MEDIATYPE_Video, MEDIASUBTYPE_RGB32);
    add(CLSID_ACMWrapper,           L, u"ACM Wrapper",            0x600000, true,  MEDIATYPE_Audio, N, false, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM);
    add(CLSID_CMpegAudioCodec,      L, u"MPEG Audio Decoder",     0x03680001, true, MEDIATYPE_Audio, N, false, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM);
    add(CLSID_CMpegVideoCodec,      L, u"MPEG Video Decoder",     0x40000001, true, MEDIATYPE_Video, N, false, true, MEDIATYPE_Video, MEDIASUBTYPE_RGB32);
    add(CLSID_MPEGLayer3Decoder,    L, u"MPEG Layer-3 Decoder",   0x810000, true,  MEDIATYPE_Audio, N, false, true, MEDIATYPE_Audio, MEDIASUBTYPE_PCM);
    add(CLSID_SmartTee,             L, u"Smart Tee",              0x200000, true,  N, N, false, true, N, N);
    add(CLSID_FileWriter,           L, u"File writer",            0x200000, true,  MEDIATYPE_Stream, N, true, false, N, N);
    add(CLSID_AviDest,              L, u"AVI Mux",                0x200000, true,  N, N, false, true, MEDIATYPE_Stream, MEDIASUBTYPE_Avi);
    add(CLSID_WMAsfReader,          L, u"WM ASF Reader",          0x400000, false, N, N, false, true, MEDIATYPE_Video, N);
    add(CLSID_DMOWrapperFilter,     L, u"DMO Wrapper Filter",     0x600000, true,  N, N, false, true, N, N);
    add(CLSID_DVDNavigator,         L, u"DVD Navigator",          0x600000, false, N, N, false, true, MEDIATYPE_Video, N);
    add(CLSID_MediaStreamFilter,    L, u"Media Stream Filter",    0x200000, true,  N, N, true,  false, N, N);
}

/* ================================================================== DirectShow binary FilterData encoder & parser */

static inline DWORD read_le32(const BYTE *p) { return tt_rd32_le(p); }
static inline void push_le32(std::vector<BYTE> &buf, DWORD v)
{
    BYTE b[4];
    memcpy(b, &v, 4);
    buf.insert(buf.end(), b, b + 4);
}
static inline void patch_le32(std::vector<BYTE> &buf, size_t off, DWORD v)
{
    memcpy(buf.data() + off, &v, 4);
}

static HRESULT build_filter_data_blob(const REGFILTER2_ *prf2, std::vector<BYTE> *out)
{
    if (!prf2 || !out || !tt_mem_readable(prf2, sizeof(*prf2))) return E_POINTER;
    out->clear();
    if (prf2->dwVersion != 1 && prf2->dwVersion != 2) return E_INVALIDARG;
    ULONG cPins = (prf2->dwVersion == 1) ? prf2->cPins : prf2->cPins2;
    if (cPins > 128) return E_INVALIDARG;

    struct PatchRef { size_t off; GUID g; };
    struct MedPatch { size_t off; REGPINMEDIUM_ m; };
    std::vector<PatchRef> guid_refs;
    std::vector<MedPatch> med_refs;

    push_le32(*out, 2); /* always binary format version 2 */
    push_le32(*out, prf2->dwMerit);
    push_le32(*out, cPins);
    push_le32(*out, 0);

    if (prf2->dwVersion == 1 && cPins > 0) {
        size_t pb = 0;
        if (!prf2->rgPins || !tt::checked_mul((size_t)cPins, sizeof(REGFILTERPINS_), &pb) || !tt_mem_readable(prf2->rgPins, pb))
            return E_POINTER;
        for (ULONG i = 0; i < cPins; ++i) {
            const REGFILTERPINS_ &p = prf2->rgPins[i];
            if (p.nMediaTypes > 256) return E_INVALIDARG;
            DWORD flags = (p.bZero ? 1u : 0u) | (p.bRendered ? 2u : 0u) | (p.bMany ? 4u : 0u) | (p.bOutput ? 8u : 0u);
            DWORD psig = (DWORD)((BYTE)('0' + (i % 10))) | ((DWORD)'p' << 8) | ((DWORD)'i' << 16) | ((DWORD)'3' << 24);
            push_le32(*out, psig);
            push_le32(*out, flags);
            push_le32(*out, 0);
            push_le32(*out, p.nMediaTypes);
            push_le32(*out, 0);
            push_le32(*out, 0);
            if (p.nMediaTypes > 0) {
                size_t tb = 0;
                if (!p.lpMediaType || !tt::checked_mul((size_t)p.nMediaTypes, sizeof(REGPINTYPES_), &tb) || !tt_mem_readable(p.lpMediaType, tb))
                    return E_POINTER;
                for (UINT j = 0; j < p.nMediaTypes; ++j) {
                    DWORD tsig = (DWORD)((BYTE)('0' + (j % 10))) | ((DWORD)'t' << 8) | ((DWORD)'y' << 16) | ((DWORD)'3' << 24);
                    push_le32(*out, tsig);
                    push_le32(*out, 0);
                    GUID maj = GUID_NULL_, min = GUID_NULL_;
                    if (p.lpMediaType[j].clsMajorType && tt_mem_readable(p.lpMediaType[j].clsMajorType, sizeof(GUID)))
                        memcpy(&maj, p.lpMediaType[j].clsMajorType, sizeof(GUID));
                    if (p.lpMediaType[j].clsMinorType && tt_mem_readable(p.lpMediaType[j].clsMinorType, sizeof(GUID)))
                        memcpy(&min, p.lpMediaType[j].clsMinorType, sizeof(GUID));
                    guid_refs.push_back({ out->size(), maj });
                    push_le32(*out, 0);
                    guid_refs.push_back({ out->size(), min });
                    push_le32(*out, 0);
                }
            }
        }
    } else if (prf2->dwVersion == 2 && cPins > 0) {
        size_t pb = 0;
        if (!prf2->rgPins2 || !tt::checked_mul((size_t)cPins, sizeof(REGFILTERPINS2_), &pb) || !tt_mem_readable(prf2->rgPins2, pb))
            return E_POINTER;
        for (ULONG i = 0; i < cPins; ++i) {
            const REGFILTERPINS2_ &p = prf2->rgPins2[i];
            if (p.nMediaTypes > 256 || p.nMediums > 64) return E_INVALIDARG;
            DWORD psig = (DWORD)((BYTE)('0' + (i % 10))) | ((DWORD)'p' << 8) | ((DWORD)'i' << 16) | ((DWORD)'3' << 24);
            push_le32(*out, psig);
            push_le32(*out, p.dwFlags);
            push_le32(*out, p.cInstances);
            push_le32(*out, p.nMediaTypes);
            push_le32(*out, p.nMediums);
            if (p.clsPinCategory && tt_mem_readable(p.clsPinCategory, sizeof(GUID))) {
                GUID cat{};
                memcpy(&cat, p.clsPinCategory, sizeof(GUID));
                guid_refs.push_back({ out->size(), cat });
            }
            push_le32(*out, 0);
            if (p.nMediaTypes > 0) {
                size_t tb = 0;
                if (!p.lpMediaType || !tt::checked_mul((size_t)p.nMediaTypes, sizeof(REGPINTYPES_), &tb) || !tt_mem_readable(p.lpMediaType, tb))
                    return E_POINTER;
                for (UINT j = 0; j < p.nMediaTypes; ++j) {
                    DWORD tsig = (DWORD)((BYTE)('0' + (j % 10))) | ((DWORD)'t' << 8) | ((DWORD)'y' << 16) | ((DWORD)'3' << 24);
                    push_le32(*out, tsig);
                    push_le32(*out, 0);
                    GUID maj = GUID_NULL_, min = GUID_NULL_;
                    if (p.lpMediaType[j].clsMajorType && tt_mem_readable(p.lpMediaType[j].clsMajorType, sizeof(GUID)))
                        memcpy(&maj, p.lpMediaType[j].clsMajorType, sizeof(GUID));
                    if (p.lpMediaType[j].clsMinorType && tt_mem_readable(p.lpMediaType[j].clsMinorType, sizeof(GUID)))
                        memcpy(&min, p.lpMediaType[j].clsMinorType, sizeof(GUID));
                    guid_refs.push_back({ out->size(), maj });
                    push_le32(*out, 0);
                    guid_refs.push_back({ out->size(), min });
                    push_le32(*out, 0);
                }
            }
            if (p.nMediums > 0) {
                size_t mb = 0;
                if (!p.lpMedium || !tt::checked_mul((size_t)p.nMediums, sizeof(REGPINMEDIUM_), &mb) || !tt_mem_readable(p.lpMedium, mb))
                    return E_POINTER;
                for (UINT m = 0; m < p.nMediums; ++m) {
                    med_refs.push_back({ out->size(), p.lpMedium[m] });
                    push_le32(*out, 0);
                }
            }
        }
    }

    /* Deduplicated GUID pool */
    std::vector<std::pair<GUID, DWORD>> gpool;
    for (const auto &r : guid_refs) {
        DWORD off = 0;
        for (const auto &e : gpool) {
            if (e.first == r.g) { off = e.second; break; }
        }
        if (!off) {
            off = (DWORD)out->size();
            const BYTE *gp = (const BYTE *)&r.g;
            out->insert(out->end(), gp, gp + sizeof(GUID));
            gpool.push_back({ r.g, off });
        }
        patch_le32(*out, r.off, off);
    }
    /* Deduplicated REGPINMEDIUM pool */
    std::vector<std::pair<REGPINMEDIUM_, DWORD>> mpool;
    for (const auto &r : med_refs) {
        DWORD off = 0;
        for (const auto &e : mpool) {
            if (memcmp(&e.first, &r.m, sizeof(REGPINMEDIUM_)) == 0) { off = e.second; break; }
        }
        if (!off) {
            off = (DWORD)out->size();
            const BYTE *mp = (const BYTE *)&r.m;
            out->insert(out->end(), mp, mp + sizeof(REGPINMEDIUM_));
            mpool.push_back({ r.m, off });
        }
        patch_le32(*out, r.off, off);
    }
    return S_OK;
}

static HRESULT parse_filter_data_blob(const BYTE *data, ULONG cb, BYTE **out_slot)
{
    if (!out_slot || !tt_mem_writable(out_slot, sizeof(*out_slot))) return E_POINTER;
    *out_slot = nullptr;
    if (!data || cb < 16 || !tt_mem_readable(data, cb)) return E_INVALIDARG;

    DWORD ver = read_le32(data + 0);
    DWORD merit = read_le32(data + 4);
    DWORD cPins = read_le32(data + 8);
    if (ver != 2 || cPins > 128) return E_INVALIDARG;

    /* Pass 1: validate structure & offsets with checked arithmetic */
    size_t pos = 16;
    size_t total_types = 0, total_meds = 0, total_guids = 0;
    for (DWORD i = 0; i < cPins; ++i) {
        size_t end_hdr = 0;
        if (!tt::checked_add(pos, (size_t)24, &end_hdr) || end_hdr > cb) return E_INVALIDARG;
        DWORD nTypes = read_le32(data + pos + 12);
        DWORD nMeds = read_le32(data + pos + 16);
        DWORD catOff = read_le32(data + pos + 20);
        if (nTypes > 256 || nMeds > 64) return E_INVALIDARG;
        if (catOff != 0) {
            size_t catEnd = 0;
            if (!tt::checked_add((size_t)catOff, sizeof(GUID), &catEnd) || catEnd > cb) return E_INVALIDARG;
            total_guids++;
        }
        pos = end_hdr;
        size_t typesBytes = 0, typesEnd = 0;
        if (!tt::checked_mul((size_t)nTypes, (size_t)16, &typesBytes) ||
            !tt::checked_add(pos, typesBytes, &typesEnd) || typesEnd > cb)
            return E_INVALIDARG;
        for (DWORD j = 0; j < nTypes; ++j) {
            DWORD majOff = read_le32(data + pos + 8);
            DWORD minOff = read_le32(data + pos + 12);
            size_t e1 = 0, e2 = 0;
            if (majOff != 0 && (!tt::checked_add((size_t)majOff, sizeof(GUID), &e1) || e1 > cb)) return E_INVALIDARG;
            if (minOff != 0 && (!tt::checked_add((size_t)minOff, sizeof(GUID), &e2) || e2 > cb)) return E_INVALIDARG;
            total_guids += 2;
            pos += 16;
        }
        size_t medsBytes = 0, medsEnd = 0;
        if (!tt::checked_mul((size_t)nMeds, (size_t)4, &medsBytes) ||
            !tt::checked_add(pos, medsBytes, &medsEnd) || medsEnd > cb)
            return E_INVALIDARG;
        for (DWORD m = 0; m < nMeds; ++m) {
            DWORD mOff = read_le32(data + pos);
            size_t me = 0;
            if (!tt::checked_add((size_t)mOff, sizeof(REGPINMEDIUM_), &me) || me > cb) return E_INVALIDARG;
            pos += 4;
        }
        if (!tt::checked_add(total_types, (size_t)nTypes, &total_types) ||
            !tt::checked_add(total_meds, (size_t)nMeds, &total_meds))
            return E_INVALIDARG;
    }

    /* Pass 2: compute single CoTaskMemAlloc layout with checked arithmetic */
    auto align_up = [](size_t v, size_t a, size_t *res) -> bool {
        size_t tmp = 0;
        if (!tt::checked_add(v, a - 1, &tmp)) return false;
        *res = tmp & ~(a - 1);
        return true;
    };
    size_t sz = sizeof(REGFILTER2_);
    size_t pins_off = 0, types_off = 0, meds_off = 0, guids_off = 0, slot_off = 0, sz_part = 0, total = 0;
    if (!align_up(sz, alignof(REGFILTERPINS2_), &pins_off) ||
        !tt::checked_mul((size_t)cPins, sizeof(REGFILTERPINS2_), &sz_part) ||
        !tt::checked_add(pins_off, sz_part, &sz))
        return E_OUTOFMEMORY;
    if (!align_up(sz, alignof(REGPINTYPES_), &types_off) ||
        !tt::checked_mul(total_types, sizeof(REGPINTYPES_), &sz_part) ||
        !tt::checked_add(types_off, sz_part, &sz))
        return E_OUTOFMEMORY;
    if (!align_up(sz, alignof(REGPINMEDIUM_), &meds_off) ||
        !tt::checked_mul(total_meds, sizeof(REGPINMEDIUM_), &sz_part) ||
        !tt::checked_add(meds_off, sz_part, &sz))
        return E_OUTOFMEMORY;
    if (!align_up(sz, alignof(GUID), &guids_off) ||
        !tt::checked_mul(total_guids, sizeof(GUID), &sz_part) ||
        !tt::checked_add(guids_off, sz_part, &sz))
        return E_OUTOFMEMORY;
    if (!align_up(sz, alignof(REGFILTER2_ *), &slot_off) ||
        !tt::checked_add(slot_off, sizeof(REGFILTER2_ *), &total))
        return E_OUTOFMEMORY;

    BYTE *block = (BYTE *)co_zalloc(total);
    if (!block) return E_OUTOFMEMORY;

    auto *rf = (REGFILTER2_ *)block;
    auto *pins = cPins ? (REGFILTERPINS2_ *)(block + pins_off) : nullptr;
    auto *types = total_types ? (REGPINTYPES_ *)(block + types_off) : nullptr;
    auto *meds = total_meds ? (REGPINMEDIUM_ *)(block + meds_off) : nullptr;
    auto *guids = total_guids ? (GUID *)(block + guids_off) : nullptr;

    rf->dwVersion = 2;
    rf->dwMerit = merit;
    rf->cPins2 = cPins;
    rf->rgPins2 = pins;

    pos = 16;
    size_t ti = 0, mi = 0, gi = 0;
    for (DWORD i = 0; i < cPins; ++i) {
        DWORD flags = read_le32(data + pos + 4);
        DWORD inst = read_le32(data + pos + 8);
        DWORD nTypes = read_le32(data + pos + 12);
        DWORD nMeds = read_le32(data + pos + 16);
        DWORD catOff = read_le32(data + pos + 20);
        pos += 24;

        pins[i].dwFlags = flags;
        pins[i].cInstances = inst;
        pins[i].nMediaTypes = nTypes;
        pins[i].lpMediaType = nTypes ? &types[ti] : nullptr;
        pins[i].nMediums = nMeds;
        pins[i].lpMedium = nMeds ? &meds[mi] : nullptr;
        if (catOff != 0) {
            memcpy(&guids[gi], data + catOff, sizeof(GUID));
            pins[i].clsPinCategory = &guids[gi++];
        } else {
            pins[i].clsPinCategory = nullptr;
        }
        for (DWORD j = 0; j < nTypes; ++j) {
            DWORD majOff = read_le32(data + pos + 8);
            DWORD minOff = read_le32(data + pos + 12);
            pos += 16;
            if (majOff != 0) memcpy(&guids[gi], data + majOff, sizeof(GUID));
            else guids[gi] = GUID_NULL_;
            types[ti].clsMajorType = &guids[gi++];
            if (minOff != 0) memcpy(&guids[gi], data + minOff, sizeof(GUID));
            else guids[gi] = GUID_NULL_;
            types[ti].clsMinorType = &guids[gi++];
            ti++;
        }
        for (DWORD m = 0; m < nMeds; ++m) {
            DWORD mOff = read_le32(data + pos);
            pos += 4;
            memcpy(&meds[mi++], data + mOff, sizeof(REGPINMEDIUM_));
        }
    }
    auto **slot = (REGFILTER2_ **)(block + slot_off);
    *slot = rf;
    *out_slot = (BYTE *)slot;
    return S_OK;
}

static std::vector<BYTE> make_filter_data_for_entry(const FilterRegEntry &e)
{
    std::vector<BYTE> blob;
    if (e.clsid == CLSID_Colour) {
        /* Windows Color Space Converter exposes 2 pins (input, output) with the 6 RGB subtypes
         * in reverse order (RGB8..ARGB32), producing the 368-byte FilterData blob. */
        static const REGPINTYPES_ kColorTypes[6] = {
            { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB8_ },
            { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB555 },
            { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB565 },
            { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB24 },
            { &MEDIATYPE_Video, &MEDIASUBTYPE_RGB32 },
            { &MEDIATYPE_Video, &MEDIASUBTYPE_ARGB32_ },
        };
        REGFILTERPINS2_ pins[2] = {};
        pins[0].dwFlags = 0;
        pins[0].cInstances = 0;
        pins[0].nMediaTypes = 6;
        pins[0].lpMediaType = kColorTypes;
        pins[1].dwFlags = 8; /* REG_PINFLAG_B_OUTPUT */
        pins[1].cInstances = 0;
        pins[1].nMediaTypes = 6;
        pins[1].lpMediaType = kColorTypes;
        REGFILTER2_ rf{};
        rf.dwVersion = 2;
        rf.dwMerit = e.merit;
        rf.cPins2 = 2;
        rf.rgPins2 = pins;
        build_filter_data_blob(&rf, &blob);
        return blob;
    }
    REGPINTYPES_ in_t{ &e.in_major, &e.in_sub };
    REGPINTYPES_ out_t{ &e.out_major, &e.out_sub };
    REGFILTERPINS2_ pins[2] = {};
    ULONG np = 0;
    if (e.has_input) {
        pins[np].dwFlags = e.is_renderer ? 2u /* REG_PINFLAG_B_RENDERER */ : 0u;
        pins[np].cInstances = 1;
        pins[np].nMediaTypes = 1;
        pins[np].lpMediaType = &in_t;
        np++;
    }
    if (e.has_output) {
        pins[np].dwFlags = 8u /* REG_PINFLAG_B_OUTPUT */;
        pins[np].cInstances = 1;
        pins[np].nMediaTypes = 1;
        pins[np].lpMediaType = &out_t;
        np++;
    }
    REGFILTER2_ rf{};
    rf.dwVersion = 2;
    rf.dwMerit = e.merit;
    rf.cPins2 = np;
    rf.rgPins2 = np ? pins : nullptr;
    build_filter_data_blob(&rf, &blob);
    return blob;
}

static SAFEARRAY *make_byte_safearray(const std::vector<BYTE> &bytes)
{
    typedef SAFEARRAY *(WINAPI *sacv_t)(VARTYPE, LONG, ULONG);
    typedef HRESULT (WINAPI *saad_t)(SAFEARRAY *, void **);
    typedef HRESULT (WINAPI *sauad_t)(SAFEARRAY *);
    typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
    auto fn_create = (sacv_t)tt_builtin_lookup("oleaut32", "SafeArrayCreateVector");
    auto fn_access = (saad_t)tt_builtin_lookup("oleaut32", "SafeArrayAccessData");
    auto fn_unaccess = (sauad_t)tt_builtin_lookup("oleaut32", "SafeArrayUnaccessData");
    auto fn_destroy = (sad_t)tt_builtin_lookup("oleaut32", "SafeArrayDestroy");
    if (!fn_create || !fn_access || !fn_unaccess || !fn_destroy) return nullptr;
    SAFEARRAY *psa = fn_create(VT_UI1, 0, (ULONG)bytes.size());
    if (!psa) return nullptr;
    if (!bytes.empty()) {
        void *dst = nullptr;
        if (fn_access(psa, &dst) < 0 || !dst) { fn_destroy(psa); return nullptr; }
        memcpy(dst, bytes.data(), bytes.size());
        fn_unaccess(psa);
    }
    return psa;
}

static HRESULT read_byte_safearray(SAFEARRAY *psa, std::vector<BYTE> *out)
{
    if (!psa || !tt_mem_readable(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
    typedef UINT (WINAPI *sagdim_t)(SAFEARRAY *);
    typedef UINT (WINAPI *sagelsz_t)(SAFEARRAY *);
    typedef HRESULT (WINAPI *sagbnd_t)(SAFEARRAY *, UINT, LONG *);
    typedef HRESULT (WINAPI *saad_t)(SAFEARRAY *, void **);
    typedef HRESULT (WINAPI *sauad_t)(SAFEARRAY *);
    auto fn_dim = (sagdim_t)tt_builtin_lookup("oleaut32", "SafeArrayGetDim");
    auto fn_elsz = (sagelsz_t)tt_builtin_lookup("oleaut32", "SafeArrayGetElemsize");
    auto fn_lb = (sagbnd_t)tt_builtin_lookup("oleaut32", "SafeArrayGetLBound");
    auto fn_ub = (sagbnd_t)tt_builtin_lookup("oleaut32", "SafeArrayGetUBound");
    auto fn_access = (saad_t)tt_builtin_lookup("oleaut32", "SafeArrayAccessData");
    auto fn_unaccess = (sauad_t)tt_builtin_lookup("oleaut32", "SafeArrayUnaccessData");
    if (!fn_dim || !fn_elsz || !fn_lb || !fn_ub || !fn_access || !fn_unaccess) return E_FAIL;
    if (fn_dim(psa) != 1 || fn_elsz(psa) != 1) return E_INVALIDARG;
    LONG lb = 0, ub = -1;
    if (fn_lb(psa, 1, &lb) < 0 || fn_ub(psa, 1, &ub) < 0) return E_INVALIDARG;
    int64_t diff = (int64_t)ub - (int64_t)lb + 1;
    if (diff < 0 || diff > 16 * 1024 * 1024) return E_INVALIDARG;
    size_t count = (size_t)diff;
    out->clear();
    if (count > 0) {
        void *src = nullptr;
        if (fn_access(psa, &src) < 0) return E_INVALIDARG;
        if (!src || !tt_mem_readable(src, count)) { fn_unaccess(psa); return E_INVALIDARG; }   /* M1: still locked */
        out->resize(count);
        memcpy(out->data(), src, count);
        fn_unaccess(psa);
    }
    return S_OK;
}

/* ================================================================== devenum: PropertyBag, DeviceMoniker, EnumMoniker, SystemDeviceEnum */

struct PropEntry {
    std::u16string key;
    VARTYPE vt;
    std::u16string sval;
    LONG lval;
    std::vector<BYTE> bval = {};
};

struct IEnumDMO_devenum : tt::IUnknown {
    virtual HRESULT WINAPI Next(DWORD cItemsToFetch, GUID *pCLSID, WCHAR **Names, DWORD *pcItemsFetched) = 0;
    virtual HRESULT WINAPI Skip(DWORD cItemsToSkip) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumDMO_devenum **ppEnum) = 0;
};

TT_GUID(DMOCATEGORY_AUDIO_DECODER_, 0x57f2db8b, 0xe6bb, 0x4513, 0x9d, 0x43, 0xdc, 0xd2, 0xa6, 0x59, 0x31, 0x25);
TT_GUID(DMOCATEGORY_VIDEO_DECODER_, 0x4a69b442, 0x28be, 0x4991, 0x96, 0x9c, 0xb5, 0x00, 0xad, 0xf5, 0xd8, 0xa8);
TT_GUID(DMOCATEGORY_AUDIO_ENCODER_, 0x33d9a761, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(DMOCATEGORY_VIDEO_ENCODER_, 0x33d9a760, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(DMOCATEGORY_AUDIO_EFFECT_,  0xf3602b3f, 0x0592, 0x48df, 0xa4, 0xcd, 0x67, 0x47, 0x21, 0xe7, 0xeb, 0xeb);
TT_GUID(DMOCATEGORY_VIDEO_EFFECT_,  0xd990ee14, 0x776c, 0x4723, 0xbe, 0x46, 0x3d, 0xa2, 0xf5, 0x6f, 0x10, 0xb9);

static pthread_mutex_t g_cm_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<GUID, std::u16string>> g_cm_reg_keys;

static bool moniker_reg_subkey(const std::u16string &disp, std::u16string *subkey, bool *is_cm_out = nullptr)
{
    if (is_cm_out) *is_cm_out = false;
    bool is_cm = disp.size() > 11 && u16_ieq(disp.substr(0, 11), u"@device:cm:");
    bool is_sw = !is_cm && disp.size() > 11 && u16_ieq(disp.substr(0, 11), u"@device:sw:");
    if (!is_cm && !is_sw) return false;
    if (is_cm_out) *is_cm_out = is_cm;
    std::u16string tail = disp.substr(11);
    size_t sep = tail.find(u'\\');
    if (sep != std::u16string::npos)
        *subkey = u"CLSID\\" + tail.substr(0, sep) + u"\\Instance\\" + tail.substr(sep + 1);
    else
        *subkey = u"CLSID\\" + tail + u"\\Instance";
    return true;
}

static bool reg_subkey_exists_hkcr(const std::u16string &subkey)
{
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto fn_open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto fn_close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!fn_open || !fn_close) return true;
    HANDLE hk = nullptr;
    if (fn_open((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */,
                (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */, &hk) != 0)
        return false;
    fn_close(hk);
    return true;
}

static void reg_write_prop_hkcr(const std::u16string &subkey, const PropEntry &e)
{
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *setval_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto fn_create = (create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto fn_set = (setval_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto fn_close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!fn_create || !fn_set || !fn_close) return;
    HANDLE hk = nullptr;
    if (fn_create((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */,
                  (const WCHAR *)subkey.c_str(), 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) != 0)
        return;
    if (e.vt == VT_BSTR) {
        fn_set(hk, (const WCHAR *)e.key.c_str(), 0, 1 /* REG_SZ */,
               (const BYTE *)e.sval.c_str(), (DWORD)((e.sval.size() + 1) * sizeof(WCHAR)));
    } else if (e.vt == VT_I4) {
        DWORD v = (DWORD)e.lval;
        fn_set(hk, (const WCHAR *)e.key.c_str(), 0, 4 /* REG_DWORD */, (const BYTE *)&v, sizeof(v));
    } else if (e.vt == (VT_ARRAY | VT_UI1)) {
        fn_set(hk, (const WCHAR *)e.key.c_str(), 0, 3 /* REG_BINARY */,
               e.bval.empty() ? (const BYTE *)"" : e.bval.data(), (DWORD)e.bval.size());
    }
    fn_close(hk);
}

static bool reg_read_prop_hkcr(const std::u16string &subkey, const std::u16string &val_name, PropEntry *out)
{
    if (!out) return false;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto fn_open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto fn_query = (query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    auto fn_close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!fn_open || !fn_query || !fn_close) return false;
    HANDLE hk = nullptr;
    if (fn_open((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */,
                (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */, &hk) != 0)
        return false;
    DWORD type = 0, cb = 0;
    LONG rc = fn_query(hk, (const WCHAR *)val_name.c_str(), nullptr, &type, nullptr, &cb);
    if (rc != 0 || cb > 65536u) { fn_close(hk); return false; }
    std::vector<BYTE> raw(cb ? cb : 2u, 0);
    if (cb > 0 && fn_query(hk, (const WCHAR *)val_name.c_str(), nullptr, &type, raw.data(), &cb) != 0) {
        fn_close(hk);
        return false;
    }
    fn_close(hk);
    out->key = val_name;
    if (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) {
        out->vt = VT_BSTR;
        size_t n = cb / sizeof(char16_t);
        out->sval.clear();
        for (size_t i = 0; i < n; ++i) {
            char16_t ch = 0;
            memcpy(&ch, raw.data() + i * sizeof(char16_t), sizeof(char16_t));
            if (!ch) break;
            out->sval.push_back(ch);
        }
        return true;
    }
    if (type == 4 /* REG_DWORD */ && cb >= sizeof(DWORD)) {
        DWORD v = 0;
        memcpy(&v, raw.data(), sizeof(v));
        out->vt = VT_I4;
        out->lval = (LONG)v;
        return true;
    }
    if (type == 3 /* REG_BINARY */) {
        out->vt = (VARTYPE)(VT_ARRAY | VT_UI1);
        out->bval.assign(raw.begin(), raw.begin() + cb);
        return true;
    }
    return false;
}

class DeviceMonikerImpl;

class MemPropertyBag final : public IPropertyBag_ {
    LONG refs_ = 1;
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<PropEntry> props_;
    DeviceMonikerImpl *owner_ = nullptr;
    bool wrote_reg_ = false;

    explicit MemPropertyBag(std::vector<PropEntry> init = {}, DeviceMonikerImpl *owner = nullptr);
    ~MemPropertyBag();

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IPropertyBag_) {
            AddRef();
            *out = static_cast<IPropertyBag_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(const WCHAR *name, VARIANT *var, tt::IUnknown *err_log) override;
    HRESULT WINAPI Write(const WCHAR *name, VARIANT *var) override;
};

struct ISeqStream_ds : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};
TT_GUID(IID_ISeqStream_ds, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

/* the stream a program saves to or loads from, referenced */
static HRESULT seq_stream_of(void *pStm, ISeqStream_ds **out)
{
    if (!pStm || !tt_probe_com_iface(pStm, 3, true)) return E_POINTER;
    ISeqStream_ds *stm = nullptr;
    HRESULT hr;
    { tt::AppCall ac; hr = static_cast<tt::IUnknown *>(pStm)->QueryInterface(IID_ISeqStream_ds, (void **)&stm); }
    if (hr < 0 || !stm) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(stm, 5, true)) { tt::com_release_safe(stm); return E_FAIL; }
    *out = stm;
    return S_OK;
}

class DeviceMonikerParse final : public ttcom::IParseDisplayName {
public:
    DeviceMonikerImpl *owner_;
    explicit DeviceMonikerParse(DeviceMonikerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI ParseDisplayName(ttcom::IBindCtx *bc, WCHAR *name, ULONG *eaten, ttcom::IMoniker **out) override;
};

class DeviceMonikerImpl final : public tt::AggCom<DeviceMonikerImpl, ttcom::IMoniker> {
public:
    GUID category_ = GUID_NULL_;
    GUID target_clsid_ = GUID_NULL_;
    std::u16string display_name_;
    std::vector<PropEntry> props_;
    bool is_dmo_ = false;
    pthread_mutex_t bag_lock_ = PTHREAD_MUTEX_INITIALIZER;
    MemPropertyBag *bag_ = nullptr; /* weak pointer cleared by MemPropertyBag::Release() before delete */
    DeviceMonikerParse parse_{ this };

    DeviceMonikerImpl() = default;
    DeviceMonikerImpl(const GUID &cat, const GUID &target, std::u16string disp, std::vector<PropEntry> props, bool is_dmo = false)
        : category_(cat), target_clsid_(target), display_name_(std::move(disp)), props_(std::move(props)), is_dmo_(is_dmo) {}
    ~DeviceMonikerImpl() { pthread_mutex_destroy(&bag_lock_); }

    void clear_bag(MemPropertyBag *b)
    {
        pthread_mutex_lock(&bag_lock_);
        if (bag_ == b) bag_ = nullptr;
        pthread_mutex_unlock(&bag_lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IPersist || g == IID_IPersistStream_ || g == IID_IMoniker_) {
            AddRef();
            *out = static_cast<ttcom::IMoniker *>(this);
            return S_OK;
        }
        if (g == ttcom::IID_IParseDisplayName) {
            AddRef();
            *out = static_cast<ttcom::IParseDisplayName *>(&parse_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetClassID(GUID *clsid) override
    {
        if (!clsid) return E_INVALIDARG;
        if (!tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
        *clsid = CLSID_DeviceMoniker;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    /* what a program keeps of the device its user chose: the display name with its 0 (bug: nothing) */
    HRESULT WINAPI Load(void *stm) override;
    HRESULT WINAPI Save(void *stm, BOOL) override;
    HRESULT WINAPI GetSizeMax(ULONGLONG *sz) override
    {
        if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_POINTER;
        *sz = (display_name_.size() + 1) * sizeof(WCHAR);
        return S_OK;
    }
    HRESULT WINAPI BindToObject(ttcom::IBindCtx *, ttcom::IMoniker *, const GUID &riid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(riid, out, &g)) return E_POINTER;
        if (target_clsid_ == GUID_NULL_) return CLASS_E_CLASSNOTAVAILABLE_;
        if (is_dmo_) {
            tt::IUnknown *wrap = nullptr;
            HRESULT hr = co_create_helper(CLSID_DMOWrapperFilter, IID_IUnknown, (void **)&wrap);
            if (hr < 0 || !wrap) return hr < 0 ? hr : E_FAIL;
            IDMOWrapperFilter_ *init = nullptr;
            if (wrap->QueryInterface(IID_IDMOWrapperFilter_, (void **)&init) >= 0 && init) {
                hr = init->Init(target_clsid_, category_);
                init->Release();
            }
            if (hr >= 0) hr = wrap->QueryInterface(g, out);
            wrap->Release();
            return hr;
        }
        /* the filter learns from the bag which device it is (bug: only the AVI compressor did, a sound device was ignored) */
        tt::IUnknown *obj = nullptr;
        HRESULT hr = co_create_helper(target_clsid_, IID_IUnknown, (void **)&obj);
        if (hr < 0 || !obj) return hr < 0 ? hr : E_FAIL;
        IPersistPropertyBag_ *ppb = nullptr;
        if (obj->QueryInterface(IID_IPersistPropertyBag_, (void **)&ppb) >= 0 && ppb) {
            IPropertyBag_ *bag = nullptr;
            if (BindToStorage(nullptr, nullptr, IID_IPropertyBag_, (void **)&bag) >= 0 && bag) {
                (void)ppb->Load(bag, nullptr);
                bag->Release();
            }
            ppb->Release();
        }
        hr = obj->QueryInterface(g, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI BindToStorage(ttcom::IBindCtx *, ttcom::IMoniker *, const GUID &riid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(riid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IPropertyBag_) {
            pthread_mutex_lock(&bag_lock_);
            MemPropertyBag *bag = bag_;
            if (bag && bag->try_addref()) {
                pthread_mutex_unlock(&bag_lock_);
                *out = static_cast<IPropertyBag_ *>(bag);
                return S_OK;
            }
            pthread_mutex_unlock(&bag_lock_);

            /* Take owner reference outside bag_lock_ so aggregated outer_->AddRef() never runs
             * while holding bag_lock_. MemPropertyBag adopts this reference on success. */
            AddRef();
            bool adopted = false;
            pthread_mutex_lock(&bag_lock_);
            bag = bag_;
            if (bag && bag->try_addref()) {
                pthread_mutex_unlock(&bag_lock_);
                Release();
                *out = static_cast<IPropertyBag_ *>(bag);
                return S_OK;
            }
            bag = new (std::nothrow) MemPropertyBag(props_, this);
            if (bag) {
                bag_ = bag;
                adopted = true;
            }
            pthread_mutex_unlock(&bag_lock_);
            if (!adopted) {
                Release();
                return E_OUTOFMEMORY;
            }
            *out = static_cast<IPropertyBag_ *>(bag);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Reduce(ttcom::IBindCtx *, DWORD, ttcom::IMoniker **, ttcom::IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        AddRef();
        *out = this;
        return (HRESULT)0x000401E2; /* MK_S_REDUCED_TO_SELF */
    }
    HRESULT WINAPI ComposeWith(ttcom::IMoniker *right, BOOL only_if_not_generic, ttcom::IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (!right || !tt_probe_com_iface(right, 23, true)) return E_INVALIDARG;
        if (only_if_not_generic) return (HRESULT)0x800401E2u; /* MK_E_NEEDGENERIC */
        typedef HRESULT (WINAPI *cgc_t)(ttcom::IMoniker *, ttcom::IMoniker *, ttcom::IMoniker **);
        auto fn = (cgc_t)tt_builtin_lookup("ole32", "CreateGenericComposite");
        if (!fn) return E_FAIL;
        AddRef();
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = fn(this, right, out); }
        Release();
        return hr;
    }
    /* Non-composite (atomic) moniker returns S_OK with *out = NULL per MSDN IMoniker::Enum. */
    static HRESULT enum_atomic_moniker(ttcom::IEnumMoniker **out)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return S_OK;
    }
    HRESULT WINAPI Enum(BOOL, ttcom::IEnumMoniker **out) override
    {
        return enum_atomic_moniker(out);
    }
    HRESULT WINAPI IsEqual(ttcom::IMoniker *other) override
    {
        if (!other) return E_INVALIDARG;
        if (other == this) return S_OK;
        if (!tt_probe_com_iface(other, 21, true)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *p) { static_cast<DeviceMonikerImpl *>(p)->Release(); });
        WCHAR *dn = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = other->GetDisplayName(nullptr, nullptr, &dn); }
        if (hr < 0 || !dn) return S_FALSE;
        refs.hold(dn, [](void *p) { tt_CoTaskMemFree(p); });
        std::u16string s;
        bool ok = safe_read_wstr(dn, 4096, &s);
        bool eq = ok && u16_ieq(s, display_name_.c_str());
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        DWORD v = TT_FNV1A_32_OFFSET;
        for (char16_t c : display_name_) {
            if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
            v = (v ^ (DWORD)c) * TT_FNV1A_32_PRIME;
        }
        *h = v;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(ttcom::IBindCtx *, ttcom::IMoniker *, ttcom::IMoniker *) override { return S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(ttcom::IBindCtx *, ttcom::IMoniker *, void *ft) override
    {
        if (!ft || !tt_mem_writable(ft, 8)) return E_POINTER;
        return (HRESULT)0x800401E3u; /* MK_E_UNAVAILABLE */
    }
    HRESULT WINAPI Inverse(ttcom::IMoniker **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return (HRESULT)0x800401EC; /* MK_E_NOINVERSE */
    }
    HRESULT WINAPI CommonPrefixWith(ttcom::IMoniker *, ttcom::IMoniker **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return (HRESULT)0x800401EE; /* MK_E_NOPREFIX */
    }
    HRESULT WINAPI RelativePathTo(ttcom::IMoniker *other, ttcom::IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (!other || !tt_probe_com_iface(other, 23, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *p) { static_cast<DeviceMonikerImpl *>(p)->Release(); });
        if (IsEqual(other) == S_OK) {
            refs.give(this);
            *out = this;
            return (HRESULT)0x000401E5u; /* MK_S_HIM */
        }
        typedef HRESULT (WINAPI *mrp_t)(ttcom::IMoniker *, ttcom::IMoniker *, ttcom::IMoniker **, BOOL);
        auto fn = (mrp_t)tt_builtin_lookup("ole32", "MonikerRelativePathTo");
        HRESULT hr = (HRESULT)0x800401E8u /* MK_E_NOTBINDABLE */;
        if (fn) { tt::AppCall app; hr = fn(this, other, out, TRUE); }
        return hr;
    }
    HRESULT WINAPI GetDisplayName(ttcom::IBindCtx *, ttcom::IMoniker *, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = co_dup_u16(display_name_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI ParseDisplayName(ttcom::IBindCtx *, ttcom::IMoniker *, WCHAR *name, ULONG *eaten, ttcom::IMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (eaten && !tt_mem_writable(eaten, sizeof(*eaten))) return E_POINTER;
        if (!name) return E_POINTER;
        std::u16string s;
        if (!safe_read_wstr(name, 2048, &s)) return E_POINTER;
        GUID cat = GUID_NULL_;
        GUID target = GUID_NULL_;
        std::vector<PropEntry> props;
        bool is_cm = s.size() >= 11 && u16_ieq(s.substr(0, 11), u"@device:cm:");
        bool is_sw = !is_cm && s.size() >= 11 && u16_ieq(s.substr(0, 11), u"@device:sw:");
        if ((is_cm || is_sw) && s.size() > 50 && s[49] == u'\\' && parse_guid_u16(s, 11, &cat)) {
            std::u16string inst = s.substr(50);
            GUID parsed{};
            if (inst.size() == 38 && parse_guid_u16(inst, 0, &parsed)) {
                target = parsed;
                FilterRegEntry hit{};
                bool found = false;
                pthread_mutex_lock(&g_reg_lock);
                seed_builtin_filters_locked();
                for (const auto &e : g_reg_filters) {
                    if (e.clsid == target && e.category == cat) { hit = e; found = true; break; }
                }
                pthread_mutex_unlock(&g_reg_lock);
                if (found) {
                    std::u16string cls_s = guid_to_u16(target);
                    std::u16string friendly = (is_cm && hit.legacy) ? cls_s : hit.name;
                    props.push_back({ u"FriendlyName", VT_BSTR, friendly, 0 });
                    props.push_back({ u"CLSID", VT_BSTR, cls_s, 0 });
                    props.push_back({ u"Description", VT_BSTR, hit.name, 0 });
                    std::vector<BYTE> fdata = make_filter_data_for_entry(hit);
                    if (!fdata.empty())
                        props.push_back({ u"FilterData", (VARTYPE)(VT_ARRAY | VT_UI1), {}, 0, std::move(fdata) });
                }
            } else if (cat == CLSID_AudioRendererCategory) {
                /* @device:cm:{E0F158E1-...}\DirectSound: {GUID} or \<FriendlyName> */
                struct DsDev { GUID guid; std::u16string name; };
                struct DsEnum {
                    static BOOL WINAPI cb(const GUID *g, const WCHAR *desc, const WCHAR *, void *ctx)
                    {
                        auto *v = (std::vector<DsDev> *)ctx;
                        DsDev d{};
                        if (g && tt_mem_readable(g, sizeof(GUID))) memcpy(&d.guid, g, sizeof(GUID));
                        if (desc) safe_read_wstr(desc, 256, &d.name);
                        v->push_back(std::move(d));
                        return TRUE;
                    }
                };
                std::vector<DsDev> ds_devs;
                typedef BOOL (WINAPI *ds_cb_t)(const GUID *, const WCHAR *, const WCHAR *, void *);
                typedef HRESULT (WINAPI *ds_enum_t)(ds_cb_t, void *);
                if (auto fn = (ds_enum_t)tt_builtin_lookup("dsound", "DirectSoundEnumerateW"))
                    fn(&DsEnum::cb, &ds_devs);
                bool ds_prefix = inst.size() >= 12 && u16_ieq(inst.substr(0, 12), u"DirectSound:");
                size_t ds_off = ds_prefix ? 12 : 0;
                if (ds_prefix && ds_off < inst.size() && inst[ds_off] == u' ') ds_off++;
                GUID ds_guid = GUID_NULL_;
                bool matched_ds = false;
                std::u16string friendly;
                if (ds_prefix && inst.size() - ds_off >= 38 && parse_guid_u16(inst, ds_off, &ds_guid)) {
                    matched_ds = true;
                    if (ds_guid == GUID_NULL_) {
                        friendly = u"Default DirectSound Device";
                    } else {
                        for (const auto &d : ds_devs) {
                            if (d.guid == ds_guid && !d.name.empty()) {
                                friendly = u"DirectSound: " + d.name;
                                break;
                            }
                        }
                        if (friendly.empty()) friendly = inst;
                    }
                } else {
                    if (ds_prefix) {
                        std::u16string tail = inst.substr(ds_off);
                        for (const auto &d : ds_devs) {
                            if (!d.name.empty() && u16_ieq(tail, d.name.c_str())) {
                                matched_ds = true;
                                ds_guid = d.guid;
                                friendly = u"DirectSound: " + d.name;
                                break;
                            }
                        }
                    }
                    if (!matched_ds && u16_ieq(inst, u"Default DirectSound Device")) {
                        matched_ds = true;
                        friendly = u"Default DirectSound Device";
                    }
                }
                if (matched_ds) {
                    target = CLSID_DSoundRender;
                    std::u16string cls_s = guid_to_u16(CLSID_DSoundRender);
                    props.push_back({ u"FriendlyName", VT_BSTR, friendly, 0 });
                    props.push_back({ u"CLSID", VT_BSTR, cls_s, 0 });
                    props.push_back({ u"DSGuid", VT_BSTR, guid_to_u16(ds_guid), 0 });
                } else if (u16_ieq(inst, u"Default WaveOut Device") || (inst.size() >= 9 && u16_ieq(inst.substr(0, 9), u"WaveOut: "))) {
                    target = CLSID_AudioRender;
                    props.push_back({ u"FriendlyName", VT_BSTR, inst, 0 });
                    props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AudioRender), 0 });
                    props.push_back({ u"WaveOutId", VT_I4, {}, -1 });
                } else {
                    struct WO_CAPS { WORD wMid, wPid; UINT ver; WCHAR szPname[32]; DWORD fmt; WORD ch, rsv; DWORD sup; };
                    typedef UINT (WINAPI *num_t)(void);
                    typedef UINT (WINAPI *caps_t)(UINT_PTR, WO_CAPS *, UINT);
                    typedef UINT (WINAPI *msg_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
                    auto fn_num = (num_t)tt_builtin_lookup("winmm", "waveOutGetNumDevs");
                    auto fn_caps = (caps_t)tt_builtin_lookup("winmm", "waveOutGetDevCapsW");
                    auto fn_msg = (msg_t)tt_builtin_lookup("winmm", "waveOutMessage");
                    bool is_wave_ep = inst.size() > 5 && u16_ieq(inst.substr(0, 5), u"wave:");
                    std::u16string ep_want = is_wave_ep ? inst.substr(5) : std::u16string();
                    UINT n = fn_num ? fn_num() : 0;
                    for (UINT i = 0; i < n && i < 64 && fn_caps; ++i) {
                        WO_CAPS caps{};
                        if (fn_caps((UINT_PTR)i, &caps, sizeof(caps)) != 0) continue;
                        caps.szPname[31] = 0;
                        std::u16string pname((const char16_t *)caps.szPname);
                        bool match = !is_wave_ep && u16_ieq(inst, pname.c_str());
                        if (!match && is_wave_ep && fn_msg) {
                            WCHAR ep[256] = {};
                            if (fn_msg((HANDLE)(uintptr_t)i, 0x0811 /* DRV_QUERYFUNCTIONINSTANCEID */,
                                       (DWORD_PTR)ep, sizeof(ep)) == 0) {
                                ep[255] = 0;
                                std::u16string eps((const char16_t *)ep);
                                size_t pos = eps.find(u'}');
                                if (pos != std::u16string::npos && pos + 2 <= eps.size() &&
                                    u16_ieq(ep_want, eps.substr(pos + 2).c_str()))
                                    match = true;
                            }
                        }
                        if (match) {
                            target = CLSID_AudioRender;
                            props.push_back({ u"FriendlyName", VT_BSTR, pname, 0 });
                            props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AudioRender), 0 });
                            props.push_back({ u"WaveOutId", VT_I4, {}, (LONG)i });
                            break;
                        }
                    }
                }
            } else if (is_cm && cat == CLSID_AudioInputDeviceCategory) {
                struct WI_CAPS { WORD wMid, wPid; UINT ver; WCHAR szPname[32]; DWORD fmt; WORD ch, rsv; };
                typedef UINT (WINAPI *num_t)(void);
                typedef UINT (WINAPI *caps_t)(UINT_PTR, WI_CAPS *, UINT);
                typedef UINT (WINAPI *msg_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
                auto fn_num = (num_t)tt_builtin_lookup("winmm", "waveInGetNumDevs");
                auto fn_caps = (caps_t)tt_builtin_lookup("winmm", "waveInGetDevCapsW");
                auto fn_msg = (msg_t)tt_builtin_lookup("winmm", "waveInMessage");
                bool is_wave_ep = inst.size() > 5 && u16_ieq(inst.substr(0, 5), u"wave:");
                std::u16string ep_want = is_wave_ep ? inst.substr(5) : std::u16string();
                UINT n = fn_num ? fn_num() : 0;
                for (UINT i = 0; i < n && i < 64 && fn_caps; ++i) {
                    WI_CAPS caps{};
                    if (fn_caps((UINT_PTR)i, &caps, sizeof(caps)) != 0) continue;
                    caps.szPname[31] = 0;
                    std::u16string pname((const char16_t *)caps.szPname);
                    bool match = !is_wave_ep && u16_ieq(inst, pname.c_str());
                    if (!match && is_wave_ep && fn_msg) {
                        WCHAR ep[256] = {};
                        if (fn_msg((HANDLE)(uintptr_t)i, 0x0811 /* DRV_QUERYFUNCTIONINSTANCEID */,
                                   (DWORD_PTR)ep, sizeof(ep)) == 0) {
                            ep[255] = 0;
                            std::u16string eps((const char16_t *)ep);
                            size_t pos = eps.find(u'}');
                            if (pos != std::u16string::npos && pos + 2 <= eps.size() &&
                                u16_ieq(ep_want, eps.substr(pos + 2).c_str()))
                                match = true;
                        }
                    }
                    if (match) {
                        target = CLSID_AudioRecord;
                        props.push_back({ u"FriendlyName", VT_BSTR, pname, 0 });
                        props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AudioRecord), 0 });
                        props.push_back({ u"WaveInId", VT_I4, {}, (LONG)i });
                        break;
                    }
                }
            } else if (is_cm && cat == CLSID_MidiRendererCategory) {
                if (u16_ieq(inst, u"Default MidiOut Device")) {
                    target = CLSID_AVIMIDIRender;
                    props.push_back({ u"FriendlyName", VT_BSTR, inst, 0 });
                    props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AVIMIDIRender), 0 });
                    props.push_back({ u"MidiOutId", VT_I4, {}, -1 });
                } else {
                    struct MO_CAPS { WORD wMid, wPid; UINT ver; WCHAR szPname[32]; WORD tech, voices, notes, mask; DWORD sup; };
                    typedef UINT (WINAPI *num_t)(void);
                    typedef UINT (WINAPI *caps_t)(UINT_PTR, MO_CAPS *, UINT);
                    auto fn_num = (num_t)tt_builtin_lookup("winmm", "midiOutGetNumDevs");
                    auto fn_caps = (caps_t)tt_builtin_lookup("winmm", "midiOutGetDevCapsW");
                    UINT n = fn_num ? fn_num() : 0;
                    for (UINT i = 0; i < n && i < 64 && fn_caps; ++i) {
                        MO_CAPS caps{};
                        if (fn_caps((UINT_PTR)i, &caps, sizeof(caps)) != 0) continue;
                        caps.szPname[31] = 0;
                        std::u16string pname((const char16_t *)caps.szPname);
                        if (u16_ieq(inst, pname.c_str())) {
                            target = CLSID_AVIMIDIRender;
                            props.push_back({ u"FriendlyName", VT_BSTR, pname, 0 });
                            props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AVIMIDIRender), 0 });
                            props.push_back({ u"MidiOutId", VT_I4, {}, (LONG)i });
                            break;
                        }
                    }
                }
            } else if (is_cm && cat == CLSID_VideoCompressorCategory && inst.size() == 4) {
                struct ICINFO_P {
                    DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
                    WCHAR szName[16], szDescription[128], szDriver[128];
                };
                typedef BOOL (WINAPI *icinfo_t)(DWORD, DWORD, ICINFO_P *);
                typedef HANDLE (WINAPI *icopen_t)(DWORD, DWORD, UINT);
                typedef LRESULT (WINAPI *icgetinfo_t)(HANDLE, ICINFO_P *, DWORD);
                typedef LRESULT (WINAPI *icclose_t)(HANDLE);
                auto fn_icinfo = (icinfo_t)tt_builtin_lookup("msvfw32", "ICInfo");
                auto fn_icopen = (icopen_t)tt_builtin_lookup("msvfw32", "ICOpen");
                auto fn_icgetinfo = (icgetinfo_t)tt_builtin_lookup("msvfw32", "ICGetInfo");
                auto fn_icclose = (icclose_t)tt_builtin_lookup("msvfw32", "ICClose");
                if (fn_icinfo) {
                    for (DWORD idx = 0; idx < 256; ++idx) {
                        ICINFO_P info{};
                        info.dwSize = sizeof(info);
                        if (!fn_icinfo(0x63646976u /* 'vidc' */, idx, &info)) break;
                        char16_t fcc[5] = {
                            (char16_t)(info.fccHandler & 0xFFu),
                            (char16_t)((info.fccHandler >> 8) & 0xFFu),
                            (char16_t)((info.fccHandler >> 16) & 0xFFu),
                            (char16_t)((info.fccHandler >> 24) & 0xFFu),
                            0
                        };
                        if (u16_ieq(inst, fcc)) {
                            if (fn_icopen && fn_icgetinfo && fn_icclose) {
                                HANDLE hic = fn_icopen(0x63646976u, info.fccHandler, 4 /* ICMODE_QUERY */);
                                if (hic) {
                                    ICINFO_P info2{};
                                    info2.dwSize = sizeof(info2);
                                    if (fn_icgetinfo(hic, &info2, sizeof(info2)) > 0 && info2.szDescription[0])
                                        memcpy(info.szDescription, info2.szDescription, sizeof(info.szDescription));
                                    fn_icclose(hic);
                                }
                            }
                            info.szDescription[127] = 0;
                            std::u16string desc((const char16_t *)info.szDescription);
                            if (desc.empty()) desc = fcc;
                            target = CLSID_AVICo;
                            props.push_back({ u"FriendlyName", VT_BSTR, desc, 0 });
                            props.push_back({ u"CLSID", VT_BSTR, guid_to_u16(CLSID_AVICo), 0 });
                            props.push_back({ u"FccHandler", VT_BSTR, fcc, 0 });
                            break;
                        }
                    }
                }
            }
        } else if (s.size() >= 88 && u16_ieq(s.substr(0, 12), u"@device:dmo:")) {
            GUID parsed_t{}, parsed_c{};
            if (parse_guid_u16(s, 12, &parsed_t) && parse_guid_u16(s, 50, &parsed_c)) {
                target = parsed_t;
                cat = parsed_c;
            }
            auto *m = new (std::nothrow) DeviceMonikerImpl(cat, target, s, std::move(props), true);
            if (!m) return E_OUTOFMEMORY;
            if (eaten) *eaten = (ULONG)s.size();
            *out = m;
            return S_OK;
        }
        auto *m = new (std::nothrow) DeviceMonikerImpl(cat, target, s, std::move(props));
        if (!m) return E_OUTOFMEMORY;
        if (eaten) *eaten = (ULONG)s.size();
        *out = m;
        return S_OK;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *mksys) override
    {
        if (!mksys || !tt_mem_writable(mksys, sizeof(*mksys))) return E_POINTER;
        *mksys = 0; /* MKSYS_NONE */
        return S_FALSE;
    }
};

HRESULT WINAPI DeviceMonikerImpl::Save(void *pStm, BOOL)
{
    ISeqStream_ds *stm = nullptr;
    if (HRESULT hr = seq_stream_of(pStm, &stm); hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<ISeqStream_ds *>(p)); });
    const ULONG bytes = (ULONG)((display_name_.size() + 1) * sizeof(char16_t));
    ULONG wr = 0;
    HRESULT hr;
    { tt::AppCall ac; hr = stm->Write(display_name_.c_str(), bytes, &wr); }
    return hr < 0 ? hr : wr == bytes ? S_OK : E_FAIL;
}
HRESULT WINAPI DeviceMonikerImpl::Load(void *pStm)
{
    if (pStm && !display_name_.empty()) return S_OK;   /* a moniker does not change: others may be reading it */
    ISeqStream_ds *stm = nullptr;
    if (HRESULT hr = seq_stream_of(pStm, &stm); hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<ISeqStream_ds *>(p)); });
    HRESULT hr = S_OK;
    std::u16string name;
    while (hr >= 0) {
        char16_t c = 0;
        ULONG got = 0;
        { tt::AppCall ac; hr = stm->Read(&c, sizeof c, &got); }
        if (hr < 0 || (got == sizeof c && !c)) break;
        if (got != sizeof c || name.size() >= 2047) hr = E_FAIL;
        else name += c;
    }
    refs.undo(stm);
    if (hr < 0) return hr;
    ttcom::IMoniker *mk = nullptr;
    hr = ParseDisplayName(nullptr, nullptr, (WCHAR *)name.data(), nullptr, &mk);
    if (hr < 0) return hr;
    auto *m = static_cast<DeviceMonikerImpl *>(mk);
    category_ = m->category_;
    target_clsid_ = m->target_clsid_;
    is_dmo_ = m->is_dmo_;
    props_ = std::move(m->props_);
    display_name_ = std::move(name);
    mk->Release();
    return S_OK;
}
HRESULT WINAPI DeviceMonikerParse::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DeviceMonikerParse::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DeviceMonikerParse::Release() { return owner_->Release(); }
HRESULT WINAPI DeviceMonikerParse::ParseDisplayName(ttcom::IBindCtx *bc, WCHAR *name, ULONG *eaten, ttcom::IMoniker **out)
{
    return owner_->ParseDisplayName(bc, nullptr, name, eaten, out);
}

/* Adopts an existing AddRef on owner (if non-null) taken by caller outside bag_lock_. */
MemPropertyBag::MemPropertyBag(std::vector<PropEntry> init, DeviceMonikerImpl *owner)
    : props_(std::move(init)), owner_(owner)
{
}
HRESULT WINAPI MemPropertyBag::Read(const WCHAR *name, VARIANT *var, tt::IUnknown *err_log)
{
    (void)err_log;
    if (!name || !var || !tt_mem_writable(var, sizeof(VARIANT))) return E_POINTER;
    std::u16string k;
    if (!safe_read_wstr(name, 256, &k)) return E_POINTER;
    VARTYPE want_vt = var->vt;

    if (owner_ && owner_->is_dmo_) {
        typedef HRESULT (WINAPI *dmo_name_t)(const GUID *, WCHAR *);
        auto fn_name = (dmo_name_t)tt_builtin_lookup("msdmo", "DMOGetName");
        WCHAR buf[128] = {};
        if (!fn_name || fn_name(&owner_->target_clsid_, buf) < 0) return E_FAIL;
        if (u16_ieq(k, u"FriendlyName")) {
            if (want_vt != VT_EMPTY && want_vt != VT_BSTR) return E_INVALIDARG;
            buf[127] = 0;
            std::u16string nm((const char16_t *)buf);
            BSTR b = alloc_bstr_u16(nm);
            if (!b) return E_OUTOFMEMORY;
            memset(var, 0, sizeof(VARIANT));
            var->vt = VT_BSTR;
            var->bstrVal = b;
            return S_OK;
        }
        return HRESULT(0x80070490); /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    }

    if (owner_) {
        bool check_reg = false;
        pthread_mutex_lock(&lock_);
        check_reg = wrote_reg_;
        pthread_mutex_unlock(&lock_);
        if (check_reg) {
            std::u16string subkey;
            if (moniker_reg_subkey(owner_->display_name_, &subkey) && !reg_subkey_exists_hkcr(subkey)) {
                pthread_mutex_lock(&lock_);
                props_.clear();
                wrote_reg_ = false;
                pthread_mutex_unlock(&lock_);
                return HRESULT(0x80070002); /* ERROR_FILE_NOT_FOUND */
            }
        }
    }

    auto emit_entry = [&](const PropEntry &hit) -> HRESULT {
        if (hit.vt == (VT_ARRAY | VT_UI1)) {
            if (want_vt != VT_EMPTY && want_vt != (VT_ARRAY | VT_UI1)) return E_INVALIDARG;
            SAFEARRAY *psa = make_byte_safearray(hit.bval);
            if (!psa) return E_OUTOFMEMORY;
            memset(var, 0, sizeof(VARIANT));
            var->vt = VT_ARRAY | VT_UI1;
            var->parray = psa;
            return S_OK;
        }
        if (want_vt == VT_EMPTY || want_vt == hit.vt) {
            memset(var, 0, sizeof(VARIANT));
            var->vt = hit.vt;
            if (hit.vt == VT_BSTR) {
                var->bstrVal = alloc_bstr_u16(hit.sval);
                if (!var->bstrVal) return E_OUTOFMEMORY;
            } else if (hit.vt == VT_I4) {
                var->lVal = hit.lval;
            }
            return S_OK;
        }
        return E_INVALIDARG;
    };

    pthread_mutex_lock(&lock_);
    for (const auto &p : props_) {
        if (u16_ieq(p.key, k.c_str())) {
            PropEntry hit = p;
            pthread_mutex_unlock(&lock_);
            return emit_entry(hit);
        }
    }
    pthread_mutex_unlock(&lock_);

    if (owner_) {
        std::u16string subkey;
        PropEntry reg_hit{};
        if (moniker_reg_subkey(owner_->display_name_, &subkey) && reg_read_prop_hkcr(subkey, k, &reg_hit))
            return emit_entry(reg_hit);
    }
    return HRESULT(0x80070002); /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
}
HRESULT WINAPI MemPropertyBag::Write(const WCHAR *name, VARIANT *var)
{
    if (!name || !var || !tt_mem_readable(var, sizeof(VARIANT))) return E_POINTER;
    if (owner_ && owner_->is_dmo_) return (HRESULT)0x80070005; /* E_ACCESSDENIED */
    std::u16string k;
    if (!safe_read_wstr(name, 256, &k)) return E_POINTER;
    PropEntry entry{};
    entry.key = k;
    if (var->vt == VT_BSTR) {
        entry.vt = VT_BSTR;
        if (var->bstrVal) {
            std::u16string sv;
            if (!safe_read_wstr(var->bstrVal, 4096, &sv)) return E_POINTER;
            entry.sval = std::move(sv);
        }
    } else if (var->vt == VT_I4) {
        entry.vt = VT_I4;
        entry.lval = var->lVal;
    } else if (var->vt == (VT_ARRAY | VT_UI1)) {
        entry.vt = VT_ARRAY | VT_UI1;
        HRESULT hr = read_byte_safearray(var->parray, &entry.bval);
        if (hr < 0) return hr;
    } else {
        return E_INVALIDARG;
    }
    if (owner_) {
        std::u16string subkey;
        bool is_cm = false;
        if (moniker_reg_subkey(owner_->display_name_, &subkey, &is_cm)) {
            reg_write_prop_hkcr(subkey, entry);
            if (is_cm && owner_->category_ != GUID_NULL_) {
                pthread_mutex_lock(&g_cm_reg_lock);
                bool have = false;
                for (const auto &kv : g_cm_reg_keys) {
                    if (kv.first == owner_->category_ && u16_ieq(kv.second, subkey.c_str())) { have = true; break; }
                }
                if (!have) g_cm_reg_keys.push_back({ owner_->category_, subkey });
                pthread_mutex_unlock(&g_cm_reg_lock);
            }
            pthread_mutex_lock(&lock_);
            wrote_reg_ = true;
            pthread_mutex_unlock(&lock_);
        }
    }
    pthread_mutex_lock(&lock_);
    for (auto &p : props_) {
        if (u16_ieq(p.key, k.c_str())) {
            p = std::move(entry);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
    }
    props_.push_back(std::move(entry));
    pthread_mutex_unlock(&lock_);
    return S_OK;
}
ULONG WINAPI MemPropertyBag::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        if (owner_) owner_->clear_bag(this);
        delete this;
    }
    return (ULONG)r;
}
MemPropertyBag::~MemPropertyBag()
{
    if (owner_) owner_->Release();
    pthread_mutex_destroy(&lock_);
}

class DeviceEnumMoniker final : public tt::Com<DeviceEnumMoniker, ttcom::IEnumMoniker> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<DeviceMonikerImpl *> items_;
    size_t pos_ = 0;

    explicit DeviceEnumMoniker(std::vector<DeviceMonikerImpl *> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    ~DeviceEnumMoniker()
    {
        for (auto *m : items_) if (m) m->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IEnumMoniker_) {
            AddRef();
            *out = static_cast<ttcom::IEnumMoniker *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, ttcom::IMoniker **out, ULONG *fetched) override
    {
        if (fetched) {
            if (!tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
            *fetched = 0;
        }
        if (n > 1 && !fetched) return E_INVALIDARG;
        if (n > 0) {
            size_t bytes = 0;
            if (!out || !tt::checked_mul((size_t)n, sizeof(ttcom::IMoniker *), &bytes) || !tt_mem_writable(out, bytes))
                return E_POINTER;
        }
        size_t start = 0, end = 0;
        pthread_mutex_lock(&lock_);
        start = pos_;
        size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
        ULONG got = (ULONG)((size_t)n < avail ? (size_t)n : avail);
        end = start + got;
        pos_ = end;
        pthread_mutex_unlock(&lock_);
        for (size_t i = start; i < end; ++i) {
            DeviceMonikerImpl *m = items_[i];
            m->AddRef();
            out[i - start] = m;
        }
        if (fetched) *fetched = got;
        return got == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        pthread_mutex_lock(&lock_);
        size_t rem = pos_ < items_.size() ? items_.size() - pos_ : 0;
        bool ok = n <= rem;
        pos_ += ok ? (size_t)n : rem;
        pthread_mutex_unlock(&lock_);
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&lock_);
        pos_ = 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI Clone(ttcom::IEnumMoniker **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        pthread_mutex_lock(&lock_);
        size_t p = pos_;
        pthread_mutex_unlock(&lock_);
        std::vector<DeviceMonikerImpl *> copy;
        copy.reserve(items_.size());
        for (auto *m : items_) { m->AddRef(); copy.push_back(m); }
        auto *cl = new (std::nothrow) DeviceEnumMoniker(std::move(copy), p);
        if (!cl) {
            for (auto *m : copy) if (m) m->Release();
            return E_OUTOFMEMORY;
        }
        *out = cl;
        return S_OK;
    }
};

static DeviceMonikerImpl *make_filter_moniker(const GUID &cat, const GUID &target_clsid, const std::u16string &friendly,
                                              std::vector<PropEntry> extra = {}, bool is_cm = false)
{
    std::u16string cat_s = guid_to_u16(cat);
    std::u16string cls_s = guid_to_u16(target_clsid);
    std::u16string disp = (is_cm ? u"@device:cm:" : u"@device:sw:") + cat_s + u"\\" + cls_s;
    std::vector<PropEntry> props;
    props.push_back({ u"FriendlyName", VT_BSTR, friendly, 0 });
    props.push_back({ u"CLSID", VT_BSTR, cls_s, 0 });
    props.push_back({ u"Description", VT_BSTR, friendly, 0 });
    for (auto &e : extra) props.push_back(std::move(e));
    return new (std::nothrow) DeviceMonikerImpl(cat, target_clsid, std::move(disp), std::move(props));
}

/* the device a display name stands for (nullptr: none) */
static DeviceMonikerImpl *moniker_of_name(std::u16string name)
{
    auto *parser = new (std::nothrow) DeviceMonikerImpl();
    if (!parser) return nullptr;
    ttcom::IMoniker *mk = nullptr;
    parser->ParseDisplayName(nullptr, nullptr, (WCHAR *)name.data(), nullptr, &mk);
    parser->Release();
    auto *m = static_cast<DeviceMonikerImpl *>(mk);
    if (m && m->target_clsid_ == GUID_NULL_) { m->Release(); return nullptr; }
    return m;
}

/* Query real PipeWire audio endpoints via MMDevAPI (IMMDeviceEnumerator) */
static void collect_wasapi_audio_devices(int flow, const GUID &cat, std::vector<DeviceMonikerImpl *> &out)
{
    tt_wasapi::IMMDeviceEnumerator *en = nullptr;
    if (tt_com_create(tt_wasapi::CLSID_MMDeviceEnumerator, tt_wasapi::IID_IMMDeviceEnumerator, (void **)&en) < 0 || !en)
        return;
    tt_wasapi::IMMDeviceCollection *coll = nullptr;
    if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &coll) >= 0 && coll) {
        UINT count = 0;
        if (coll->GetCount(&count) >= 0) {
            for (UINT i = 0; i < count && i < 64; ++i) {
                tt_wasapi::IMMDevice *dev = nullptr;
                if (coll->Item(i, &dev) < 0 || !dev) continue;
                std::u16string name;
                if (flow == 0) {
                    /* a wave device and a DirectSound device each, named by the endpoint's GUID (bug: all had the name and the
                     * filter of the default device, so whichever the user chose, that one played) */
                    WCHAR *id = nullptr;
                    if (dev->GetId(&id) >= 0 && id) {
                        safe_read_wstr(id, 256, &name);
                        tt_CoTaskMemFree(id);
                    }
                    dev->Release();
                    const size_t dot = name.find(u"}.");
                    if (dot == std::u16string::npos) continue;
                    for (const char16_t *kind : { u"\\wave:", u"\\DirectSound:" })
                        if (auto *m = moniker_of_name(u"@device:sw:" + guid_to_u16(cat) + kind + name.substr(dot + 2))) out.push_back(m);
                    continue;
                }
                tt_wasapi::IPropertyStore *ps = nullptr;
                if (dev->OpenPropertyStore(0 /* STGM_READ */, &ps) >= 0 && ps) {
                    PROPVARIANT pv{};
                    if (ps->GetValue(&tt_wasapi::PKEY_Device_FriendlyName, &pv) >= 0 &&
                        pv.vt == VT_LPWSTR && pv.pwszVal) {
                        safe_read_wstr(pv.pwszVal, 512, &name);
                        tt_CoTaskMemFree(pv.pwszVal);
                    }
                    ps->Release();
                }
                if (name.empty()) {
                    name = u"PipeWire Audio Input";
                }
                std::vector<PropEntry> extra;
                extra.push_back({ u"WaveInID", VT_I4, {}, (LONG)i });
                DeviceMonikerImpl *m = make_filter_moniker(cat, CLSID_AudioRecord, name, std::move(extra));
                if (m) out.push_back(m);
                dev->Release();
            }
        }
        coll->Release();
    }
    en->Release();
}

/* Enumerate installed VFW video compressors via msvfw32!ICInfo for CLSID_VideoCompressorCategory */
static void collect_vfw_video_compressors(const GUID &cat, std::vector<DeviceMonikerImpl *> &out)
{
    struct ICINFO_L {
        DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
        WCHAR szName[16], szDescription[128], szDriver[128];
    };
    static_assert(sizeof(ICINFO_L) == 568, "ICINFO_L ABI");
    typedef BOOL (WINAPI *icinfo_t)(DWORD, DWORD, ICINFO_L *);
    typedef HANDLE (WINAPI *icopen_t)(DWORD, DWORD, UINT);
    typedef LRESULT (WINAPI *icgetinfo_t)(HANDLE, ICINFO_L *, DWORD);
    typedef LRESULT (WINAPI *icclose_t)(HANDLE);
    auto fn_icinfo = (icinfo_t)tt_builtin_lookup("msvfw32", "ICInfo");
    auto fn_icopen = (icopen_t)tt_builtin_lookup("msvfw32", "ICOpen");
    auto fn_icgetinfo = (icgetinfo_t)tt_builtin_lookup("msvfw32", "ICGetInfo");
    auto fn_icclose = (icclose_t)tt_builtin_lookup("msvfw32", "ICClose");
    if (!fn_icinfo) return;
    constexpr DWORD kICTYPE_VIDEO = 0x63646976u; /* 'vidc' */
    std::u16string cat_s = guid_to_u16(cat);
    for (DWORD idx = 0; idx < 256; ++idx) {
        ICINFO_L info{};
        info.dwSize = sizeof(info);
        if (!fn_icinfo(kICTYPE_VIDEO, idx, &info)) break;
        if (fn_icopen && fn_icgetinfo && fn_icclose) {
            HANDLE hic = fn_icopen(kICTYPE_VIDEO, info.fccHandler, 4 /* ICMODE_QUERY */);
            if (hic) {
                ICINFO_L info2{};
                info2.dwSize = sizeof(info2);
                if (fn_icgetinfo(hic, &info2, sizeof(info2)) > 0 && info2.szDescription[0])
                    memcpy(info.szDescription, info2.szDescription, sizeof(info.szDescription));
                fn_icclose(hic);
            }
        }
        char16_t fcc[5] = {
            (char16_t)(info.fccHandler & 0xFFu),
            (char16_t)((info.fccHandler >> 8) & 0xFFu),
            (char16_t)((info.fccHandler >> 16) & 0xFFu),
            (char16_t)((info.fccHandler >> 24) & 0xFFu),
            0
        };
        std::u16string fcc_s(fcc, 4);
        auto bounded_u16 = [](const WCHAR *buf, size_t cap) -> std::u16string {
            size_t len = 0;
            while (len < cap && buf[len]) ++len;
            return std::u16string((const char16_t *)buf, len);
        };
        std::u16string friendly;
        if (info.szDescription[0]) friendly = bounded_u16(info.szDescription, sizeof(info.szDescription) / sizeof(info.szDescription[0]));
        else if (info.szName[0]) friendly = bounded_u16(info.szName, sizeof(info.szName) / sizeof(info.szName[0]));
        else friendly = fcc_s;
        std::u16string disp = u"@device:cm:" + cat_s + u"\\" + fcc_s;
        std::u16string cls_s = guid_to_u16(CLSID_AVICo);
        std::vector<PropEntry> props;
        props.push_back({ u"FriendlyName", VT_BSTR, friendly, 0 });
        props.push_back({ u"CLSID", VT_BSTR, cls_s, 0 });
        props.push_back({ u"FccHandler", VT_BSTR, fcc_s, 0 });
        if (auto *m = new (std::nothrow) DeviceMonikerImpl(cat, CLSID_AVICo, std::move(disp), std::move(props)))
            out.push_back(m);
    }
}

static void collect_dmo_monikers(const GUID &dmo_cat, std::vector<DeviceMonikerImpl *> &out)
{
    typedef HRESULT (WINAPI *dmo_enum_t)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, IEnumDMO_devenum **);
    auto fn_enum = (dmo_enum_t)tt_builtin_lookup("msdmo", "DMOEnum");
    if (!fn_enum) return;
    IEnumDMO_devenum *en = nullptr;
    if (fn_enum(&dmo_cat, 0, 0, nullptr, 0, nullptr, &en) < 0 || !en) return;
    std::u16string cat_s = guid_to_u16(dmo_cat);
    for (;;) {
        GUID clsid{};
        WCHAR *name = nullptr;
        DWORD got = 0;
        if (en->Next(1, &clsid, &name, &got) != S_OK || got == 0) break;
        std::u16string disp = u"@device:dmo:" + guid_to_u16(clsid) + cat_s;
        if (auto *m = new (std::nothrow) DeviceMonikerImpl(dmo_cat, clsid, std::move(disp), {}, true))
            out.push_back(m);
        if (name) tt_CoTaskMemFree(name);
    }
    en->Release();
}

static void purge_auto_cm_keys_for_cat(const GUID &cat)
{
    std::vector<std::u16string> to_del;
    pthread_mutex_lock(&g_cm_reg_lock);
    for (size_t i = 0; i < g_cm_reg_keys.size(); ) {
        if (g_cm_reg_keys[i].first == cat) {
            to_del.push_back(std::move(g_cm_reg_keys[i].second));
            g_cm_reg_keys.erase(g_cm_reg_keys.begin() + (ptrdiff_t)i);
        } else {
            i++;
        }
    }
    pthread_mutex_unlock(&g_cm_reg_lock);
    typedef LONG (WINAPI *del_t)(HANDLE, const WCHAR *);
    auto fn_del = (del_t)tt_builtin_lookup("advapi32", "RegDeleteKeyW");
    if (!fn_del) return;
    for (const auto &k : to_del)
        fn_del((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, (const WCHAR *)k.c_str());
}

static void collect_reg_sw_instances(const GUID &cat, std::vector<DeviceMonikerImpl *> &out)
{
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto fn_open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto fn_close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!fn_open || !fn_close) return;
    std::u16string cat_s = guid_to_u16(cat);
    std::u16string inst_key = u"CLSID\\" + cat_s + u"\\Instance";
    HANDLE hk = nullptr;
    if (fn_open((HANDLE)(uintptr_t)0x80000000u, (const WCHAR *)inst_key.c_str(), 0, 0x20019u, &hk) != 0)
        return;
    std::vector<std::u16string> subs;
    tt_reg_list_keys(hk, subs);
    fn_close(hk);
    for (const auto &sub_s : subs) {
        std::u16string disp = u"@device:sw:" + cat_s + u"\\" + sub_s;
        bool dup = false;
        for (const auto *m : out) {
            if (u16_ieq(m->display_name_, disp.c_str())) { dup = true; break; }
        }
        if (!dup) {
            GUID parsed = GUID_NULL_;
            if (sub_s.size() == 38) parse_guid_u16(sub_s, 0, &parsed);
            if (auto *m = new (std::nothrow) DeviceMonikerImpl(cat, parsed, std::move(disp), {}))
                out.push_back(m);
        }
    }
}

class SystemDeviceEnumImpl final : public tt::AggCom<SystemDeviceEnumImpl, ICreateDevEnum_> {
public:
    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_ICreateDevEnum_) {
            AddRef();
            *out = static_cast<ICreateDevEnum_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreateClassEnumerator(const GUID &clsidDeviceClass, ttcom::IEnumMoniker **ppEnumMoniker, DWORD dwFlags) override
    {
        (void)dwFlags;
        if (!ppEnumMoniker || !tt_mem_writable(ppEnumMoniker, sizeof(*ppEnumMoniker))) return E_POINTER;
        *ppEnumMoniker = nullptr;
        if (!tt_mem_readable(&clsidDeviceClass, sizeof(GUID))) return E_POINTER;
        GUID cat{};
        memcpy(&cat, &clsidDeviceClass, sizeof(GUID));

        std::vector<DeviceMonikerImpl *> list;
        if (cat == CLSID_AudioRendererCategory) {
            purge_auto_cm_keys_for_cat(cat);
            if (auto *m = make_filter_moniker(cat, CLSID_DSoundRender, u"Default DirectSound Device",
                                              { { u"WaveOutId", VT_I4, {}, -1 } }))
                list.push_back(m);
            if (auto *m = make_filter_moniker(cat, CLSID_AudioRender, u"Default WaveOut Device",
                                              { { u"WaveOutId", VT_I4, {}, -1 } }))
                list.push_back(m);
            collect_wasapi_audio_devices(0 /* eRender */, cat, list);
            pthread_mutex_lock(&g_reg_lock);
            seed_builtin_filters_locked();
            std::vector<FilterRegEntry> snap;
            for (const auto &e : g_reg_filters) {
                if (e.category == cat) snap.push_back(e);
            }
            pthread_mutex_unlock(&g_reg_lock);
            for (const auto &e : snap) {
                std::vector<PropEntry> extra;
                std::vector<BYTE> fdata = make_filter_data_for_entry(e);
                if (!fdata.empty())
                    extra.push_back({ u"FilterData", (VARTYPE)(VT_ARRAY | VT_UI1), {}, 0, std::move(fdata) });
                if (auto *m = make_filter_moniker(cat, e.clsid, e.name, std::move(extra), false)) list.push_back(m);
            }
            collect_reg_sw_instances(cat, list);
        } else if (cat == CLSID_AudioInputDeviceCategory) {
            collect_wasapi_audio_devices(1 /* eCapture */, cat, list);
            if (list.empty()) {
                if (auto *m = make_filter_moniker(cat, CLSID_AudioRecord, u"Default Audio Capture Device",
                                                  { { u"WaveInID", VT_I4, {}, 0 } }))
                    list.push_back(m);
            }
        } else if (cat == CLSID_VideoInputDeviceCategory) {
            for (const auto &cam : tt_cam::enumerate()) {
                std::u16string name_u16 = tt_utf8_to_u16(cam.name);
                std::u16string sym_u16 = tt_utf8_to_u16(cam.symlink);
                std::u16string dev_u16 = tt_utf8_to_u16(cam.dev_path);
                std::vector<PropEntry> extra;
                extra.push_back({ u"DevicePath", VT_BSTR, sym_u16, 0 });
                extra.push_back({ u"V4L2Path", VT_BSTR, dev_u16, 0 });
                if (auto *m = make_filter_moniker(cat, CLSID_VfwCapture, name_u16, std::move(extra)))
                    list.push_back(m);
            }
            collect_reg_sw_instances(cat, list);
        } else if (cat == CLSID_MidiRendererCategory) {
            if (auto *m = make_filter_moniker(cat, CLSID_AudioRender, u"Default MidiOut Device",
                                              { { u"MidiOutId", VT_I4, {}, 0 } }))
                list.push_back(m);
        } else if (cat == CLSID_ActiveMovieCategories) {
            struct CatInfo { const GUID *id; const char16_t *name; };
            static const CatInfo cats[] = {
                { &CLSID_LegacyAmFilterCategory,   u"DirectShow Filters" },
                { &CLSID_AudioRendererCategory,    u"Audio Renderers" },
                { &CLSID_AudioInputDeviceCategory, u"Audio Capture Sources" },
                { &CLSID_VideoInputDeviceCategory, u"Video Capture Sources" },
                { &CLSID_AudioCompressorCategory,  u"Audio Compressors" },
                { &CLSID_VideoCompressorCategory,  u"Video Compressors" },
                { &CLSID_MidiRendererCategory,     u"Midi Renderers" },
            };
            for (const auto &c : cats) {
                if (auto *m = make_filter_moniker(cat, *c.id, c.name)) list.push_back(m);
            }
        } else if (cat == CLSID_VideoCompressorCategory) {
            collect_vfw_video_compressors(cat, list);
            pthread_mutex_lock(&g_reg_lock);
            seed_builtin_filters_locked();
            std::vector<FilterRegEntry> snap;
            for (const auto &e : g_reg_filters) {
                if (e.category == cat) snap.push_back(e);
            }
            pthread_mutex_unlock(&g_reg_lock);
            for (const auto &e : snap) {
                if (auto *m = make_filter_moniker(cat, e.clsid, e.name)) list.push_back(m);
            }
        } else {
            pthread_mutex_lock(&g_reg_lock);
            seed_builtin_filters_locked();
            std::vector<FilterRegEntry> snap;
            for (const auto &e : g_reg_filters) {
                if (e.category == cat) snap.push_back(e);
            }
            pthread_mutex_unlock(&g_reg_lock);
            for (const auto &e : snap) {
                std::vector<PropEntry> extra;
                std::vector<BYTE> fdata = make_filter_data_for_entry(e);
                if (!fdata.empty()) {
                    extra.push_back({ u"FilterData", (VARTYPE)(VT_ARRAY | VT_UI1), {}, 0, std::move(fdata) });
                }
                std::u16string friendly = e.legacy ? guid_to_u16(e.clsid) : e.name;
                if (auto *m = make_filter_moniker(cat, e.clsid, friendly, std::move(extra), e.legacy)) list.push_back(m);
            }
            if (cat == CLSID_LegacyAmFilterCategory) {
                collect_dmo_monikers(DMOCATEGORY_AUDIO_DECODER_, list);
                collect_dmo_monikers(DMOCATEGORY_VIDEO_DECODER_, list);
            } else {
                collect_dmo_monikers(cat, list);
            }
            collect_reg_sw_instances(cat, list);
        }

        if (list.empty() && cat != GUID_NULL_) return S_FALSE;
        auto *en = new (std::nothrow) DeviceEnumMoniker(std::move(list));
        if (!en) {
            for (auto *m : list) if (m) m->Release();
            return E_OUTOFMEMORY;
        }
        *ppEnumMoniker = en;
        return S_OK;
    }
};

/* Category class objects (devenum's 8 category CLSIDs) */
class DevCategoryObject final : public tt::AggCom<DevCategoryObject, ICreateDevEnum_> {
public:
    GUID clsid_;
    SystemDeviceEnumImpl *inner_ = nullptr;

    explicit DevCategoryObject(const GUID &c) : clsid_(c), inner_(new (std::nothrow) SystemDeviceEnumImpl()) {}
    ~DevCategoryObject() { if (inner_) inner_->Release(); }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_ICreateDevEnum_) {
            AddRef();
            *out = static_cast<ICreateDevEnum_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateClassEnumerator(const GUID &clsidDeviceClass, ttcom::IEnumMoniker **ppEnumMoniker, DWORD dwFlags) override
    {
        return inner_ ? inner_->CreateClassEnumerator(clsidDeviceClass, ppEnumMoniker, dwFlags) : E_OUTOFMEMORY;
    }
};

/* ================================================================== Generic DirectShow Filters (quartz / qcap / qasf / l3codecx.ax) */

static inline bool is_fourcc_guid(const GUID &g)
{
    return g.d2 == 0x0000 && g.d3 == 0x0010 &&
           g.d4[0] == 0x80 && g.d4[1] == 0x00 && g.d4[2] == 0x00 && g.d4[3] == 0xaa &&
           g.d4[4] == 0x00 && g.d4[5] == 0x38 && g.d4[6] == 0x9b && g.d4[7] == 0x71;
}

static inline int colorconv_sub_idx(const GUID &s)
{
    if (s == MEDIASUBTYPE_ARGB32_) return 0;
    if (s == MEDIASUBTYPE_RGB32) return 1;
    if (s == MEDIASUBTYPE_RGB24) return 2;
    if (s == MEDIASUBTYPE_RGB565) return 3;
    if (s == MEDIASUBTYPE_RGB555) return 4;
    if (s == MEDIASUBTYPE_RGB8_) return 5;
    return -1;
}

static HRESULT colorconv_validate_mt(const AM_MEDIA_TYPE *mt)
{
    if (mt->majortype != MEDIATYPE_Video || mt->formattype != FORMAT_VideoInfo ||
        !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_) ||
        !tt_mem_readable(mt->pbFormat, sizeof(VIDEOINFOHEADER_)))
        return S_FALSE;
    int idx = colorconv_sub_idx(mt->subtype);
    if (idx < 0) return S_FALSE;
    VIDEOINFOHEADER_ vih{};
    memcpy(&vih, mt->pbFormat, sizeof(vih));
    LONG h = vih.bmiHeader.biHeight;
    if (vih.bmiHeader.biWidth <= 0 || vih.bmiHeader.biWidth > 16384 ||
        h == 0 || h == INT32_MIN || (h < 0 ? -h : h) > 16384)
        return (HRESULT)0x80040200 /* VFW_E_INVALIDMEDIATYPE */;
    if (vih.bmiHeader.biCompression == 3 /* BI_BITFIELDS */) {
        if (vih.bmiHeader.biBitCount != 16 && vih.bmiHeader.biBitCount != 32)
            return (HRESULT)0x80040200;
        if (mt->cbFormat < sizeof(VIDEOINFOHEADER_) + 12)
            return (HRESULT)0x80040200;
    }
    if (idx == 5 /* RGB8 */) {
        if (vih.bmiHeader.biClrUsed > 256 ||
            mt->cbFormat < sizeof(VIDEOINFOHEADER_) + vih.bmiHeader.biClrUsed * 4u)
            return (HRESULT)0x80040200;
    }
    return S_OK;
}

struct ICDECOMPRESSEX_DS {
    DWORD dwFlags;
    const BITMAPINFOHEADER_ *lpbiSrc;
    const void *lpSrc;
    const BITMAPINFOHEADER_ *lpbiDst;
    void *lpDst;
    int xDst, yDst, dxDst, dyDst;
    int xSrc, ySrc, dxSrc, dySrc;
};

static inline bool has_nontrivial_rects(const VIDEOINFOHEADER_ &v)
{
    return (v.rcSource.left || v.rcSource.top || v.rcSource.right || v.rcSource.bottom ||
            v.rcTarget.left || v.rcTarget.top || v.rcTarget.right || v.rcTarget.bottom);
}

/* The BITMAPINFOHEADER of a VideoInfo format block plus what a VfW codec reads behind it: biSize bytes (codec
 * extradata) from the block, palette/bitfield masks zero-padded if the block lacks them (dib_header_bytes in
 * msvfw32). False when biSize does not fit in cbFormat (malformed strf), so codecs never read past the block. */
static bool vfw_format_copy(const AM_MEDIA_TYPE *mt, std::vector<BYTE> &out)
{
    constexpr size_t off = offsetof(VIDEOINFOHEADER_, bmiHeader);
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return false;
    AM_MEDIA_TYPE snap;
    memcpy(&snap, mt, sizeof(snap));
    asm volatile("" : "+m"(snap));   /* prevent GCC from reloading live guest *mt */
    if (snap.formattype != FORMAT_VideoInfo || !snap.pbFormat || snap.cbFormat < sizeof(VIDEOINFOHEADER_) ||
        snap.cbFormat > 16u * 1024u * 1024u || !tt_mem_readable(snap.pbFormat, snap.cbFormat))
        return false;
    size_t avail = (size_t)snap.cbFormat - off;
    std::vector<BYTE> fmt(avail);
    memcpy(fmt.data(), snap.pbFormat + off, avail);
    BITMAPINFOHEADER_ bi;
    memcpy(&bi, fmt.data(), sizeof(bi));
    if (bi.biSize < sizeof(bi) || bi.biSize > avail || bi.biSize > 65536u) return false;
    size_t extra = 0;
    if (bi.biBitCount && bi.biBitCount <= 8)
        extra = (bi.biClrUsed ? (bi.biClrUsed > 256u ? 256u : bi.biClrUsed) : 1u << bi.biBitCount) * 4u;
    else if (bi.biCompression == 3 /* BI_BITFIELDS */ && bi.biSize == sizeof(bi))
        extra = 12;
    else if (bi.biClrUsed <= 256u)
        extra = bi.biClrUsed * 4u;
    size_t need = (size_t)bi.biSize + extra;
    size_t take = need < avail ? need : avail;
    out.assign(fmt.data(), fmt.data() + take);
    out.resize(need);
    return true;
}

static bool vfw_decompress_query_ex(DWORD fcc, const BITMAPINFOHEADER_ *in_bih, const VIDEOINFOHEADER_ *out_vh)
{
    typedef void *(WINAPI *icopen_t)(DWORD, DWORD, UINT);
    typedef LONG_PTR (WINAPI *icsend_t)(void *, UINT, uintptr_t, uintptr_t);
    typedef LONG_PTR (WINAPI *icclose_t)(void *);
    auto fn_open = (icopen_t)tt_builtin_lookup("msvfw32", "ICOpen");
    auto fn_send = (icsend_t)tt_builtin_lookup("msvfw32", "ICSendMessage");
    auto fn_close = (icclose_t)tt_builtin_lookup("msvfw32", "ICClose");
    if (!fn_open || !fn_send || !fn_close) return false;
    void *hic = fn_open(0x63646976u /* 'vidc' */, fcc, 2 /* ICMODE_DECOMPRESS */);
    if (!hic) return false;
    LONG_PTR res;
    if (out_vh && has_nontrivial_rects(*out_vh)) {
        ICDECOMPRESSEX_DS ex{};
        ex.lpbiSrc = in_bih;
        ex.lpbiDst = &out_vh->bmiHeader;
        ex.xDst = out_vh->rcTarget.left;
        ex.yDst = out_vh->rcTarget.top;
        ex.dxDst = out_vh->rcTarget.right - out_vh->rcTarget.left;
        ex.dyDst = out_vh->rcTarget.bottom - out_vh->rcTarget.top;
        ex.xSrc = out_vh->rcSource.left;
        ex.ySrc = out_vh->rcSource.top;
        ex.dxSrc = out_vh->rcSource.right - out_vh->rcSource.left;
        ex.dySrc = out_vh->rcSource.bottom - out_vh->rcSource.top;
        res = fn_send(hic, 0x403du /* ICM_DECOMPRESSEX_QUERY */, (uintptr_t)&ex, sizeof(ex));
    } else {
        res = fn_send(hic, 0x400bu /* ICM_DECOMPRESS_QUERY */, (uintptr_t)in_bih,
                      out_vh ? (uintptr_t)&out_vh->bmiHeader : 0);
    }
    fn_close(hic);
    return res == 0;
}

static bool vfw_decompress_query(DWORD fcc, const BITMAPINFOHEADER_ *in_bih, const BITMAPINFOHEADER_ *out_bih)
{
    if (!out_bih) return vfw_decompress_query_ex(fcc, in_bih, nullptr);
    VIDEOINFOHEADER_ vh{};
    vh.bmiHeader = *out_bih;
    return vfw_decompress_query_ex(fcc, in_bih, &vh);
}

template <class T>
struct DsRefPtr {
    T *p = nullptr;
    DsRefPtr() = default;
    explicit DsRefPtr(T *raw) noexcept : p(raw) {}
    DsRefPtr(const DsRefPtr &o) noexcept : p(o.p) { if (p) __atomic_add_fetch(&p->refs_, 1, __ATOMIC_RELAXED); }
    DsRefPtr(DsRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~DsRefPtr() { reset(); }
    DsRefPtr &operator=(const DsRefPtr &o) noexcept
    {
        if (p != o.p) {
            T *np = o.p;
            if (np) __atomic_add_fetch(&np->refs_, 1, __ATOMIC_RELAXED);
            reset(np);
        }
        return *this;
    }
    DsRefPtr &operator=(DsRefPtr &&o) noexcept
    {
        if (this != &o) {
            T *np = o.p;
            o.p = nullptr;
            reset(np);
        }
        return *this;
    }
    void reset(T *raw = nullptr) noexcept
    {
        T *old = p;
        p = raw;
        if (old && __atomic_sub_fetch(&old->refs_, 1, __ATOMIC_ACQ_REL) == 0) delete old;
    }
    void swap(DsRefPtr &o) noexcept { T *t = p; p = o.p; o.p = t; }
    T *get() const noexcept { return p; }
    T *operator->() const noexcept { return p; }
    T &operator*() const noexcept { return *p; }
    explicit operator bool() const noexcept { return p != nullptr; }
    bool operator==(const DsRefPtr &o) const noexcept { return p == o.p; }
};

struct ColorConvState {
    LONG refs_ = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; /* strict leaf lock: never held across COM calls or filter_->lock_ */
    std::shared_ptr<IMemAllocator_> out_alloc;
    IMediaSample_ *pending = nullptr;
    AM_MEDIA_TYPE *dyn_mt = nullptr;
    bool active = false;

    ~ColorConvState()
    {
        if (pending) pending->Release();
        if (dyn_mt) ds::mt_delete(dyn_mt);
        out_alloc.reset();
        pthread_mutex_destroy(&mu);
    }
    void set_out_alloc(std::shared_ptr<IMemAllocator_> a)
    {
        std::shared_ptr<IMemAllocator_> old;
        IMediaSample_ *old_p = nullptr;
        AM_MEDIA_TYPE *old_mt = nullptr;
        {
            tt::ScopedLock l(mu);
            old.swap(out_alloc);
            out_alloc.swap(a);
            if (!out_alloc) {
                old_p = pending; pending = nullptr;
                old_mt = dyn_mt; dyn_mt = nullptr;
            }
        }
        old.reset();
        if (old_p) old_p->Release();
        if (old_mt) ds::mt_delete(old_mt);
    }
    void clear_pending()
    {
        IMediaSample_ *old_p = nullptr;
        AM_MEDIA_TYPE *old_mt = nullptr;
        {
            tt::ScopedLock l(mu);
            old_p = pending; pending = nullptr;
            old_mt = dyn_mt; dyn_mt = nullptr;
        }
        if (old_p) old_p->Release();
        if (old_mt) ds::mt_delete(old_mt);
    }
    void deactivate()
    {
        std::shared_ptr<IMemAllocator_> old_a;
        IMediaSample_ *old_p = nullptr;
        AM_MEDIA_TYPE *old_mt = nullptr;
        {
            tt::ScopedLock l(mu);
            active = false;
            old_a.swap(out_alloc);
            old_p = pending; pending = nullptr;
            old_mt = dyn_mt; dyn_mt = nullptr;
        }
        old_a.reset();
        if (old_p) old_p->Release();
        if (old_mt) ds::mt_delete(old_mt);
    }
};

class ColorConvInAlloc final : public tt::Com<ColorConvInAlloc, IMemAllocator_> {
public:
    IMemAllocator_ *inner_ = nullptr;
    DsRefPtr<ColorConvState> state_;
    ColorConvInAlloc(IMemAllocator_ *in, DsRefPtr<ColorConvState> st)
        : inner_(in), state_(std::move(st)) {}
    ~ColorConvInAlloc()
    {
        if (inner_) inner_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMemAllocator }); }
    HRESULT WINAPI SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act) override { return inner_->SetProperties(req, act); }
    HRESULT WINAPI GetProperties(ALLOCATOR_PROPERTIES *p) override { return inner_->GetProperties(p); }
    HRESULT WINAPI Commit() override { return inner_->Commit(); }
    HRESULT WINAPI Decommit() override { return inner_->Decommit(); }
    HRESULT WINAPI GetBuffer(IMediaSample_ **s, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f) override;
    HRESULT WINAPI ReleaseBuffer(IMediaSample_ *s) override { return inner_->ReleaseBuffer(s); }
};

static bool ds_av_decoder_available(uint8_t in_fk)
{
#ifdef TT_HAVE_FFMPEG
    if (!tt_av_load()) return false;
    if (in_fk == 3) return av.avcodec_find_decoder(AV_CODEC_ID_MP2) != nullptr || av.avcodec_find_decoder(AV_CODEC_ID_MP1) != nullptr;
    if (in_fk == 5) return av.avcodec_find_decoder(AV_CODEC_ID_MP3) != nullptr;
    if (in_fk == 6) return av.avcodec_find_decoder(AV_CODEC_ID_MPEG2VIDEO) != nullptr || av.avcodec_find_decoder(AV_CODEC_ID_MPEG1VIDEO) != nullptr;
    return true;
#else
    (void)in_fk;
    return false;
#endif
}

#pragma pack(push, 1)
struct ACMSTREAMHEADER_DS {
    DWORD cbStruct, fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc;
    DWORD cbSrcLength, cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE *pbDst;
    DWORD cbDstLength, cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
};
#pragma pack(pop)
static_assert(sizeof(ACMSTREAMHEADER_DS) == (sizeof(void *) == 8 ? 124 : 84));

class GenericInPin final : public ds::InputPin {
public:
    GUID accept_major_;
    LONG req_align_ = 0;
    LONG req_prefix_ = 0;
    uint8_t in_fmt_kind_ = 0; /* 0=any, 1=avidec, 2=colorconv, 3=mpegaudio, 4=avico, 5=mp3dec, 6=mpegvideo */
    DWORD *fcc_ptr_ = nullptr;
    GenericInPin(ds::BaseFilter *f, const WCHAR *name, const GUID &major = GUID_NULL_,
                 const WCHAR *id = nullptr, LONG req_align = 0, LONG req_prefix = 0,
                 uint8_t in_fmt_kind = 0, DWORD *fcc_ptr = nullptr)
        : ds::InputPin(f, name, id), accept_major_(major), req_align_(req_align), req_prefix_(req_prefix),
          in_fmt_kind_(in_fmt_kind), fcc_ptr_(fcc_ptr) {}
    HRESULT on_connect(IPin_ *) override;
    void on_disconnect() override;
    HRESULT receive_can_block() override;
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        GUID accept_major;
        {
            tt::ScopedLock l(filter_->lock_);
            accept_major = accept_major_;
        }
        if (accept_major != GUID_NULL_ && mt->majortype != accept_major) return S_FALSE;
        if (in_fmt_kind_ == 1) {
            if (mt->formattype != FORMAT_VideoInfo || !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_) ||
                !tt_mem_readable(mt->pbFormat, sizeof(VIDEOINFOHEADER_)))
                return S_FALSE;
            if (!is_fourcc_guid(mt->subtype)) return S_FALSE;
            std::vector<BYTE> bih;
            if (!vfw_format_copy(mt, bih)) return S_FALSE;
            const auto *bi = (const BITMAPINFOHEADER_ *)bih.data();
            DWORD fcc = bi->biCompression ? bi->biCompression : mt->subtype.d1;
            if (!fcc || fcc == 3) return S_FALSE;
            return vfw_decompress_query(fcc, bi, nullptr) ? S_OK : S_FALSE;
        }
        if (in_fmt_kind_ == 4) {
            if (mt->formattype != FORMAT_VideoInfo || !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_) ||
                !tt_mem_readable(mt->pbFormat, sizeof(VIDEOINFOHEADER_)))
                return S_FALSE;
            if (fcc_ptr_) {
                DWORD fcc = __atomic_load_n(fcc_ptr_, __ATOMIC_ACQUIRE);
                if (fcc) {
                    typedef void *(WINAPI *icopen_t)(DWORD, DWORD, UINT);
                    typedef LONG_PTR (WINAPI *icsend_t)(void *, UINT, uintptr_t, uintptr_t);
                    typedef LONG_PTR (WINAPI *icclose_t)(void *);
                    auto fn_open = (icopen_t)tt_builtin_lookup("msvfw32", "ICOpen");
                    auto fn_send = (icsend_t)tt_builtin_lookup("msvfw32", "ICSendMessage");
                    auto fn_close = (icclose_t)tt_builtin_lookup("msvfw32", "ICClose");
                    if (fn_open && fn_send && fn_close) {
                        std::vector<BYTE> bih;
                        if (!vfw_format_copy(mt, bih)) return S_FALSE;
                        void *hic = fn_open(0x63646976u /* 'vidc' */, fcc, 1 /* ICMODE_COMPRESS */);
                        if (!hic) return S_FALSE;
                        LONG_PTR res = fn_send(hic, 0x4006u /* ICM_COMPRESS_QUERY */, (uintptr_t)bih.data(), 0);
                        fn_close(hic);
                        if (res != 0) return S_FALSE;
                    }
                }
            }
        } else if (in_fmt_kind_ == 2) {
            return colorconv_validate_mt(mt);
        } else if (in_fmt_kind_ == 3) {
            if (!ds_av_decoder_available(3)) return S_FALSE;
            if (mt->formattype != FORMAT_WaveFormatEx || !mt->pbFormat || mt->cbFormat < 16 ||
                !tt_mem_readable(mt->pbFormat, 16))
                return S_FALSE;
            if (mt->subtype != GUID_NULL_ &&
                mt->subtype != MEDIASUBTYPE_MPEG1AudioPayload &&
                mt->subtype != MEDIASUBTYPE_MPEG1Payload_ &&
                mt->subtype != MEDIASUBTYPE_MPEG1Packet_ &&
                mt->subtype != MEDIASUBTYPE_MPEG1AudioPayload_)
                return S_FALSE;
            WAVEFORMATEX_DS wf{};
            memcpy(&wf, mt->pbFormat, 16);
            if (wf.wFormatTag != 0x0050 /* WAVE_FORMAT_MPEG */) return S_FALSE;
            if (mt->cbFormat >= sizeof(WAVEFORMATEX_DS) + 2 && tt_mem_readable(mt->pbFormat, sizeof(WAVEFORMATEX_DS) + 2)) {
                WORD layer = 0;
                memcpy(&layer, mt->pbFormat + sizeof(WAVEFORMATEX_DS), sizeof(layer));
                if (layer == 4 /* ACM_MPEG_LAYER3 */) return S_FALSE;
            }
        } else if (in_fmt_kind_ == 5) {
            if (!ds_av_decoder_available(5)) return S_FALSE;
            if (mt->formattype != FORMAT_WaveFormatEx || !mt->pbFormat || mt->cbFormat < 16 ||
                !tt_mem_readable(mt->pbFormat, 16))
                return S_FALSE;
            WAVEFORMATEX_DS wf{};
            memcpy(&wf, mt->pbFormat, 16);
            if (wf.wFormatTag != 0x0055 /* WAVE_FORMAT_MPEGLAYER3 */) return S_FALSE;
        } else if (in_fmt_kind_ == 6) {
            if (!ds_av_decoder_available(6)) return S_FALSE;
            if (mt->subtype != MEDIASUBTYPE_MPEG1Payload_ && mt->subtype != MEDIASUBTYPE_MPEG1Packet_)
                return S_FALSE;
            if (mt->formattype != FORMAT_MPEGVideo || !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_))
                return S_FALSE;
        }
        return S_OK;
    }
    HRESULT allocator_requirements(ALLOCATOR_PROPERTIES *props) override
    {
        if (req_align_ == 0 && req_prefix_ == 0) return E_NOTIMPL;
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        props->cBuffers = 0;
        props->cbBuffer = 0;
        props->cbAlign = req_align_;
        props->cbPrefix = req_prefix_;
        return S_OK;
    }
};

static const GUID kFORMAT_WaveFormatEx = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

static bool parse_wave_header_mt(const std::vector<BYTE> &buf, AM_MEDIA_TYPE *mt)
{
    if (buf.size() < 12 || memcmp(buf.data(), "RIFF", 4) != 0 || memcmp(buf.data() + 8, "WAVE", 4) != 0)
        return false;
    size_t off = 12;
    while (off + 8 <= buf.size()) {
        DWORD csz = 0;
        memcpy(&csz, buf.data() + off + 4, 4);
        size_t data_off = off + 8;
        if (csz > buf.size() - data_off) break;
        if (memcmp(buf.data() + off, "fmt ", 4) == 0 && csz >= 16) {
            DWORD cb = csz < sizeof(WAVEFORMATEX_DS) ? (DWORD)sizeof(WAVEFORMATEX_DS) : csz;
            if (cb > 4096) cb = 4096;
            BYTE *pb = (BYTE *)co_zalloc(cb);
            if (!pb) return false;
            memcpy(pb, buf.data() + data_off, csz < cb ? csz : cb);
            auto *wf = (WAVEFORMATEX_DS *)pb;
            WORD max_extra = (WORD)(cb - sizeof(WAVEFORMATEX_DS));
            if (wf->cbSize > max_extra) wf->cbSize = max_extra;
            WORD tag = wf->wFormatTag;
            mt->majortype = MEDIATYPE_Audio;
            mt->subtype = (tag == 1) ? MEDIASUBTYPE_PCM : GUID{ (DWORD)tag, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            mt->bFixedSizeSamples = TRUE;
            mt->bTemporalCompression = FALSE;
            mt->lSampleSize = 1;
            mt->formattype = kFORMAT_WaveFormatEx;
            mt->cbFormat = cb;
            mt->pbFormat = pb;
            return true;
        }
        size_t step = (size_t)csz + (csz & 1u);
        if (step > buf.size() - data_off) break;
        off = data_off + step;
    }
    return false;
}

struct __attribute__((packed)) MPEG1WAVEFORMAT_DS {
    WAVEFORMATEX_DS wfx;
    WORD fwHeadLayer;
    DWORD dwHeadBitrate;
    WORD fwHeadMode;
    WORD fwHeadModeExt;
    WORD wHeadEmphasis;
    WORD fwHeadFlags;
    DWORD dwPTSLow;
    DWORD dwPTSHigh;
};
static_assert(sizeof(MPEG1WAVEFORMAT_DS) == 40, "MPEG1WAVEFORMAT_DS layout");

struct alignas(8) AM_STREAM_INFO_DS {
    REFERENCE_TIME tStart;
    REFERENCE_TIME tStop;
    DWORD dwStartCookie;
    DWORD dwStopCookie;
    DWORD dwFlags;
};
static_assert(sizeof(AM_STREAM_INFO_DS) == 32, "AM_STREAM_INFO layout");

struct StreamCtrlState {
    AM_STREAM_INFO_DS info_{ 0, 0, 0, 0, 0 };
    HRESULT start_at(pthread_mutex_t &lk, const REFERENCE_TIME *ptStart, DWORD dwCookie)
    {
        REFERENCE_TIME start_val = 0;
        if (ptStart && (!tt_mem_readable(ptStart, sizeof(*ptStart)) || !tt_peek_copy(&start_val, ptStart, sizeof(start_val))))
            return E_POINTER;
        tt::ScopedLock l(lk);
        if (!ptStart) {
            info_.dwFlags &= ~(1u /* AM_STREAM_INFO_START_DEFINED */ | 4u /* DISCARDING */);
            info_.tStart = 0;
            info_.dwStartCookie = dwCookie;
        } else if (start_val == INT64_MAX) {
            info_.dwFlags &= ~1u;
            info_.dwFlags |= 4u;
            info_.tStart = start_val;
            info_.dwStartCookie = dwCookie;
        } else {
            info_.tStart = start_val;
            info_.dwStartCookie = dwCookie;
            info_.dwFlags |= 1u;
            info_.dwFlags &= ~4u;
        }
        return S_OK;
    }
    HRESULT stop_at(pthread_mutex_t &lk, const REFERENCE_TIME *ptStop, BOOL bSendExtra, DWORD dwCookie)
    {
        REFERENCE_TIME stop_val = 0;
        if (ptStop && (!tt_mem_readable(ptStop, sizeof(*ptStop)) || !tt_peek_copy(&stop_val, ptStop, sizeof(stop_val))))
            return E_POINTER;
        tt::ScopedLock l(lk);
        if (!ptStop) {
            info_.dwFlags &= ~(2u /* AM_STREAM_INFO_STOP_DEFINED */ | 0x10u /* STOP_SEND_EXTRA */);
            info_.dwFlags |= 4u;
            info_.tStop = 0;
            info_.dwStopCookie = dwCookie;
        } else if (stop_val == INT64_MAX) {
            info_.dwFlags &= ~(2u | 0x10u);
            info_.tStop = stop_val;
            info_.dwStopCookie = dwCookie;
        } else {
            info_.tStop = stop_val;
            info_.dwStopCookie = dwCookie;
            info_.dwFlags |= 2u;
            if (bSendExtra) info_.dwFlags |= 0x10u;
            else info_.dwFlags &= ~0x10u;
        }
        return S_OK;
    }
    HRESULT get_info(pthread_mutex_t &lk, void *pInfo)
    {
        if (!pInfo || !tt_mem_writable(pInfo, sizeof(AM_STREAM_INFO_DS))) return E_POINTER;
        AM_STREAM_INFO_DS snap = tt::locked_copy(lk, info_);
        return tt_poke_copy(pInfo, &snap, sizeof(snap)) ? S_OK : E_POINTER;
    }
};

struct IAMStreamControl_ : tt::IUnknown {
    virtual HRESULT WINAPI StartAt(const REFERENCE_TIME *ptStart, DWORD dwCookie) = 0;
    virtual HRESULT WINAPI StopAt(const REFERENCE_TIME *ptStop, BOOL bSendExtra, DWORD dwCookie) = 0;
    virtual HRESULT WINAPI GetInfo(void *pInfo) = 0;
};
TT_GUID(IID_IAMStreamControl_,         0x36b73881, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);

class GenericOutPin;
class GenericOutStreamCtrl final : public IAMStreamControl_ {
public:
    GenericOutPin *pin_;
    StreamCtrlState sc_;
    explicit GenericOutStreamCtrl(GenericOutPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI StartAt(const REFERENCE_TIME *st, DWORD cookie) override;
    HRESULT WINAPI StopAt(const REFERENCE_TIME *sp, BOOL extra, DWORD cookie) override;
    HRESULT WINAPI GetInfo(void *info) override;
};
class GenericOutBufNeg final : public IAMBufferNegotiation_ {
public:
    GenericOutPin *pin_;
    explicit GenericOutBufNeg(GenericOutPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SuggestAllocatorProperties(const ALLOCATOR_PROPERTIES *pprop) override;
    HRESULT WINAPI GetAllocatorProperties(ALLOCATOR_PROPERTIES *pprop) override;
};
class GenericOutKsProp final : public IKsPropertySet_ {
public:
    GenericOutPin *pin_;
    explicit GenericOutKsProp(GenericOutPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Set(const GUID &set, DWORD, void *, DWORD, void *, DWORD) override
    {
        if (!tt_mem_readable(&set, sizeof(GUID))) return E_POINTER;
        return (HRESULT)0x80070492u /* E_PROP_SET_UNSUPPORTED */;
    }
    HRESULT WINAPI Get(const GUID &set, DWORD id, void *, DWORD, void *data, DWORD cb, DWORD *ret) override;
    HRESULT WINAPI QuerySupported(const GUID &set, DWORD id, DWORD *sup) override;
};
class GenericOutStreamCfg final : public IAMStreamConfig_ {
public:
    GenericOutPin *pin_;
    explicit GenericOutStreamCfg(GenericOutPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetFormat(AM_MEDIA_TYPE *pmt) override;
    HRESULT WINAPI GetFormat(AM_MEDIA_TYPE **ppmt) override;
    HRESULT WINAPI GetNumberOfCapabilities(int *piCount, int *piSize) override;
    HRESULT WINAPI GetStreamCaps(int iIndex, AM_MEDIA_TYPE **ppmt, BYTE *pSCC) override;
};

class GenericOutPin final : public ds::OutputPin {
public:
    ds::PassThruSeeking seeking_;
    ds::PassThruPosition position_;
    GenericOutBufNeg buf_neg_{ this };
    GenericOutKsProp ks_prop_{ this };
    GenericOutStreamCfg stream_cfg_{ this };
    GenericOutStreamCtrl stream_ctrl_{ this };
    ALLOCATOR_PROPERTIES rec_alloc_{};
    bool rec_alloc_set_ = false;
    std::shared_ptr<IMemAllocator_> rec_alloc_ref_;
    std::shared_ptr<IMemInputPin_> rec_input_ref_;
    WAVEFORMATEX_DS rec_fmt_{};
    bool rec_fmt_set_ = false;
    ds::BasePin *in_pin_;
    GUID major_, sub_;
    uint8_t fmt_kind_; /* 0=none, 1=avi, 2=wave, 3=colorconv, 4=mpeg1_audio, 5=mpeg1_video, 6=avidec, 7=avimux, 8=audiorecord, 9=mpegaudio_out, 10=mp3_out, 11=mpegvideo_out, 12=avico, 13=smarttee */
    DWORD *fcc_ptr_ = nullptr;
    GenericOutPin(ds::BaseFilter *f, const WCHAR *name, ds::BasePin *in_pin, const GUID &major = GUID_NULL_,
                  const GUID &sub = GUID_NULL_, const WCHAR *id = nullptr, uint8_t fmt_kind = 0,
                  DWORD *fcc_ptr = nullptr)
        : ds::OutputPin(f, name, id), seeking_(this, in_pin), position_(this, &seeking_),
          in_pin_(in_pin), major_(major), sub_(sub), fmt_kind_(fmt_kind), fcc_ptr_(fcc_ptr) {}
    ~GenericOutPin() override
    {
        rec_alloc_ref_.reset();
        rec_input_ref_.reset();
        release_out_pin_conn(alloc_, input_);
    }
    HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) override
    {
        if (fmt_kind_ == 13) {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            if (!in_pin_ || !in_pin_->connected()) return VFW_E_NOT_CONNECTED;
        }
        return ds::OutputPin::EnumMediaTypes(out);
    }
    HRESULT WINAPI Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt) override
    {
        HRESULT hr = ds::OutputPin::Connect(receiver, mt);
        if (fmt_kind_ == 7 && hr >= 0 && in_pin_ && in_pin_->connected()) {
            FILTER_INFO fi{};
            if (filter_->QueryFilterInfo(&fi) >= 0 && fi.pGraph) {
                fi.pGraph->Reconnect(in_pin_);
                fi.pGraph->Release();
            }
        }
        if (fmt_kind_ == 8 && hr == VFW_E_TYPE_NOT_ACCEPTED && mt &&
            mt->majortype != GUID_NULL_ && mt->subtype != GUID_NULL_ && mt->formattype != GUID_NULL_ &&
            check_type(mt) != S_OK)
            return (HRESULT)0x80040200 /* VFW_E_INVALIDMEDIATYPE */;
        return hr;
    }
    void sync_conn_refs()
    {
        IMemAllocator_ *pa = pin_alloc();
        IMemInputPin_ *pi = pin_input();
        std::shared_ptr<IMemAllocator_> ra = make_com_shared(pa, false);
        std::shared_ptr<IMemInputPin_> ri = make_com_shared(pi, false);
        std::shared_ptr<IMemAllocator_> old_a;
        std::shared_ptr<IMemInputPin_> old_i;
        {
            tt::ScopedLock l(filter_->lock_);
            old_a.swap(rec_alloc_ref_);
            rec_alloc_ref_.swap(ra);
            old_i.swap(rec_input_ref_);
            rec_input_ref_.swap(ri);
        }
        old_a.reset();
        old_i.reset();
    }
    HRESULT on_connect(IPin_ *peer) override
    {
        if (fmt_kind_ == 7) {
            if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
            /* AVI Mux output pin creates its own allocator (32 buffers, cbBuffer=0, align=1) and notifies read-only. */
            IMemInputPin_ *in = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = peer->QueryInterface(IID_IMemInputPin, (void **)&in); }
            if (qhr < 0 || !in) return E_NOINTERFACE;
            tt::CallRefs refs;
            refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
            if (!tt_probe_com_slots(in, { 4, 5 })) return E_NOINTERFACE;
            ALLOCATOR_PROPERTIES theirs{};
            { tt::AppCall app; in->GetAllocatorRequirements(&theirs); }
            ALLOCATOR_PROPERTIES req{ 32, 0, 1, 0 }, act{};
            IMemAllocator_ *a = nullptr;
            if (co_create_helper(CLSID_MemoryAllocator, IID_IMemAllocator, (void **)&a) >= 0 && a) {
                refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
                HRESULT nhr = E_FAIL;
                if (a->SetProperties(&req, &act) >= 0) { tt::AppCall app; nhr = in->NotifyAllocator(a, TRUE); }
                if (nhr >= 0) {
                    if (!adopt_conn(in, a, refs)) return VFW_E_NOT_CONNECTED;
                    sync_conn_refs();
                    return S_OK;
                }
            }
            return VFW_E_NO_ALLOCATOR;
        }
        if (fmt_kind_ == 13 && in_pin_) {
            if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
            /* SmartTee shares its input pin's allocator with Capture and Preview outputs. */
            IMemInputPin_ *in = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = peer->QueryInterface(IID_IMemInputPin, (void **)&in); }
            if (qhr < 0 || !in) return E_NOINTERFACE;
            tt::CallRefs refs;
            refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
            if (!tt_probe_com_slots(in, { 4 })) return E_NOINTERFACE;
            IMemAllocator_ *a = nullptr;
            if (static_cast<ds::InputPin *>(in_pin_)->mem_.GetAllocator(&a) >= 0 && a) {
                refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
                HRESULT nhr;
                { tt::AppCall app; nhr = in->NotifyAllocator(a, FALSE); }
                if (nhr >= 0) {
                    if (!adopt_conn(in, a, refs)) return VFW_E_NOT_CONNECTED;
                    sync_conn_refs();
                    return S_OK;
                }
            }
            return VFW_E_NO_ALLOCATOR;
        }
        if (fmt_kind_ == 8) {
            if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
            /* AudioRecord always uses its own MemoryAllocator (ignoring downstream GetAllocator). */
            IMemInputPin_ *in = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = peer->QueryInterface(IID_IMemInputPin, (void **)&in); }
            if (qhr < 0 || !in) return E_NOINTERFACE;
            tt::CallRefs refs;
            refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
            if (!tt_probe_com_slots(in, { 4 })) return E_NOINTERFACE;
            ALLOCATOR_PROPERTIES req{}, act{};
            buffer_props(&req);
            if (req.cbAlign <= 0) req.cbAlign = 1;
            IMemAllocator_ *a = nullptr;
            if (co_create_helper(CLSID_MemoryAllocator, IID_IMemAllocator, (void **)&a) >= 0 && a) {
                refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
                HRESULT nhr = E_FAIL;
                if (a->SetProperties(&req, &act) >= 0) { tt::AppCall app; nhr = in->NotifyAllocator(a, FALSE); }
                if (nhr >= 0) {
                    if (!adopt_conn(in, a, refs)) return VFW_E_NOT_CONNECTED;
                    sync_conn_refs();
                    return S_OK;
                }
            }
            return VFW_E_NO_ALLOCATOR;
        }
        HRESULT hr = ds::OutputPin::on_connect(peer);
        if (hr >= 0) {
            sync_conn_refs();
            if (fmt_kind_ == 3) sync_color_out_alloc();
        }
        return hr;
    }
    void sync_color_out_alloc();
    void close_codecs();
    HRESULT WINAPI Disconnect() override
    {
        HRESULT hr = ds::OutputPin::Disconnect();
        if (hr == S_OK) {
            std::shared_ptr<IMemAllocator_> old_a;
            std::shared_ptr<IMemInputPin_> old_i;
            {
                tt::ScopedLock l(filter_->lock_);
                if (!alloc_) old_a.swap(rec_alloc_ref_);
                if (!input_) old_i.swap(rec_input_ref_);
            }
            old_a.reset();
            old_i.reset();
            if (fmt_kind_ == 3) sync_color_out_alloc();
            close_codecs();
        }
        return hr;
    }
    HRESULT qc_notify(IBaseFilter_ *sender, Quality_ q) override
    {
        if (fmt_kind_ == 11) return S_OK;
        return ds::OutputPin::qc_notify(sender, q);
    }
    void buffer_props(ALLOCATOR_PROPERTIES *p) override
    {
        if (fmt_kind_ == 8) {
            tt::ScopedLock l(filter_->lock_);
            LONG def_cb = 32000;
            if (mt_.formattype == kFORMAT_WaveFormatEx && mt_.pbFormat && mt_.cbFormat >= 16) {
                const auto *wf = (const WAVEFORMATEX_DS *)mt_.pbFormat;
                if (wf->nAvgBytesPerSec > 0) {
                    def_cb = (LONG)(wf->nAvgBytesPerSec / 2);
                    if (def_cb >= 2) def_cb &= ~1;
                }
            }
            if (rec_alloc_set_) {
                p->cBuffers = rec_alloc_.cBuffers > 0 ? rec_alloc_.cBuffers : 4;
                p->cbBuffer = rec_alloc_.cbBuffer > 0 ? (rec_alloc_.cbBuffer >= 2 ? (rec_alloc_.cbBuffer & ~1) : rec_alloc_.cbBuffer) : def_cb;
                p->cbAlign = rec_alloc_.cbAlign > 0 ? rec_alloc_.cbAlign : 1;
                p->cbPrefix = rec_alloc_.cbPrefix >= 0 ? rec_alloc_.cbPrefix : 0;
            } else {
                p->cBuffers = 4;
                p->cbBuffer = def_cb;
                p->cbAlign = 1;
                p->cbPrefix = 0;
            }
            return;
        }
        if (fmt_kind_ == 6) {
            p->cBuffers = 1;
            p->cbAlign = 1;
            p->cbPrefix = 0;
            if (!mt_.bFixedSizeSamples) {
                p->cbBuffer = 0;
            } else {
                const BITMAPINFOHEADER_ *b = ds::mt_bih(&mt_);
                p->cbBuffer = mt_.lSampleSize > 0 ? (LONG)mt_.lSampleSize
                            : ((b && b->biSizeImage > 0) ? (LONG)b->biSizeImage : 65536);
            }
            return;
        }
        if (fmt_kind_ == 9) {
            LONG frame_samples = 1152;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_ && in_pin_->ConnectionMediaType(&in_mt) >= 0) {
                if (in_mt.pbFormat && in_mt.cbFormat >= sizeof(MPEG1WAVEFORMAT_DS)) {
                    MPEG1WAVEFORMAT_DS mwf{};
                    memcpy(&mwf, in_mt.pbFormat, sizeof(mwf));
                    if (mwf.fwHeadLayer == 1 /* ACM_MPEG_LAYER1 */) frame_samples = 384;
                }
                ds::mt_free(&in_mt);
            }
            LONG blk = 2;
            if (mt_.pbFormat && mt_.cbFormat >= 16) {
                WAVEFORMATEX_DS owf{};
                memcpy(&owf, mt_.pbFormat, 16);
                if (owf.nBlockAlign > 0) blk = owf.nBlockAlign;
            }
            p->cBuffers = 8;
            p->cbBuffer = 4 * frame_samples * blk;
            p->cbAlign = 1;
            p->cbPrefix = 0;
            return;
        }
        if (fmt_kind_ == 10) {
            p->cBuffers = 8;
            p->cbBuffer = (mt_.lSampleSize > 0 ? (LONG)mt_.lSampleSize : 2304) * 4;
            p->cbAlign = 1;
            p->cbPrefix = 0;
            return;
        }
        if (fmt_kind_ == 3 || fmt_kind_ == 11) {
            p->cBuffers = 1;
            p->cbAlign = 1;
            p->cbPrefix = 0;
            p->cbBuffer = mt_.lSampleSize > 0 ? (LONG)mt_.lSampleSize : 65536;
            return;
        }
        ds::OutputPin::buffer_props(p);
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        if (fmt_kind_ == 13) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) >= 0) {
                bool eq = (mt->majortype == in_mt.majortype && mt->subtype == in_mt.subtype &&
                           mt->formattype == in_mt.formattype && mt->cbFormat == in_mt.cbFormat &&
                           (!mt->cbFormat || (mt->pbFormat && in_mt.pbFormat &&
                                              tt_mem_readable(mt->pbFormat, mt->cbFormat) &&
                                              memcmp(mt->pbFormat, in_mt.pbFormat, mt->cbFormat) == 0)));
                ds::mt_free(&in_mt);
                if (eq) return S_OK;
            }
            IPin_ *up = nullptr;
            if (in_pin_->ConnectedTo(&up) >= 0 && up) {
                HRESULT hr = up->QueryAccept(mt);
                up->Release();
                return hr == S_OK ? S_OK : S_FALSE;
            }
            return S_FALSE;
        }
        if (fmt_kind_ == 7) {
            if (mt->majortype != GUID_NULL_ && mt->majortype != MEDIATYPE_Stream) return S_FALSE;
            if (mt->subtype != GUID_NULL_ && mt->subtype != MEDIASUBTYPE_Avi) return S_FALSE;
            return S_OK;
        }
        if (fmt_kind_ == 8) {
            if (mt->majortype != MEDIATYPE_Audio) return S_FALSE;
            if (mt->formattype != kFORMAT_WaveFormatEx || !mt->pbFormat || mt->cbFormat < 16 ||
                !tt_mem_readable(mt->pbFormat, 16))
                return S_FALSE;
            WAVEFORMATEX_DS wf{};
            memcpy(&wf, mt->pbFormat, 16);
            return wf.wFormatTag == 1 /* WAVE_FORMAT_PCM */ ? S_OK : S_FALSE;
        }
        if (fmt_kind_ == 3) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            if (colorconv_validate_mt(mt) != S_OK) return S_FALSE;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) < 0) return S_FALSE;
            const BITMAPINFOHEADER_ *ib = ds::mt_bih(&in_mt);
            const BITMAPINFOHEADER_ *ob = ds::mt_bih(mt);
            bool ok = ib && ob && ib->biWidth == ob->biWidth &&
                      (ib->biHeight < 0 ? -ib->biHeight : ib->biHeight) == (ob->biHeight < 0 ? -ob->biHeight : ob->biHeight);
            ds::mt_free(&in_mt);
            return ok ? S_OK : S_FALSE;
        }
        if (fmt_kind_ == 6) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            if (mt->majortype != MEDIATYPE_Video || mt->formattype != FORMAT_VideoInfo ||
                !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_) ||
                !tt_mem_readable(mt->pbFormat, sizeof(VIDEOINFOHEADER_)))
                return S_FALSE;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) < 0) return S_FALSE;
            std::vector<BYTE> bih;
            bool ok = false;
            if (vfw_format_copy(&in_mt, bih)) {
                const auto *ib = (const BITMAPINFOHEADER_ *)bih.data();
                DWORD fcc = ib->biCompression ? ib->biCompression : in_mt.subtype.d1;
                VIDEOINFOHEADER_ ov{};
                memcpy(&ov, mt->pbFormat, sizeof(ov));
                ok = fcc && vfw_decompress_query_ex(fcc, ib, &ov);
            }
            ds::mt_free(&in_mt);
            return ok ? S_OK : S_FALSE;
        }
        if (fmt_kind_ == 10) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            return (mt->majortype == MEDIATYPE_Audio && mt->subtype == MEDIASUBTYPE_PCM) ? S_OK : S_FALSE;
        }
        if (fmt_kind_ == 9) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            if (mt->majortype != MEDIATYPE_Audio || mt->subtype != MEDIASUBTYPE_PCM ||
                mt->formattype != kFORMAT_WaveFormatEx || !mt->pbFormat ||
                mt->cbFormat != sizeof(WAVEFORMATEX_DS) || !tt_mem_readable(mt->pbFormat, sizeof(WAVEFORMATEX_DS)))
                return S_FALSE;
            WAVEFORMATEX_DS owf{};
            memcpy(&owf, mt->pbFormat, sizeof(owf));
            if (owf.wFormatTag != 1 || owf.cbSize != 0) return S_FALSE;
            if (owf.wBitsPerSample != 16 && !(fmt_kind_ == 9 && owf.wBitsPerSample == 8)) return S_FALSE;
            if (owf.nBlockAlign != owf.nChannels * owf.wBitsPerSample / 8) return S_FALSE;
            if (owf.nAvgBytesPerSec != owf.nSamplesPerSec * owf.nBlockAlign) return S_FALSE;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) < 0) return S_FALSE;
            bool ok = false;
            if (in_mt.pbFormat && in_mt.cbFormat >= 16) {
                WAVEFORMATEX_DS iwf{};
                memcpy(&iwf, in_mt.pbFormat, 16);
                ok = (owf.nChannels == iwf.nChannels && owf.nSamplesPerSec == iwf.nSamplesPerSec);
            }
            ds::mt_free(&in_mt);
            return ok ? S_OK : S_FALSE;
        }
        if (major_ != GUID_NULL_ && mt->majortype != major_) return S_FALSE;
        if (sub_ != GUID_NULL_ && mt->subtype != sub_) return S_FALSE;
        if (fmt_kind_ == 11) {
            if (!in_pin_ || !in_pin_->connected()) return S_FALSE;
            if (mt->majortype != MEDIATYPE_Video) return S_FALSE;
            if ((mt->formattype != FORMAT_VideoInfo && mt->formattype != FORMAT_VideoInfo2) ||
                !mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_))
                return S_FALSE;
            /* Win11 CMpegVideoCodec enumerates YV12 but refuses to connect with it. */
            bool ok = (mt->subtype == MEDIASUBTYPE_Y41P_ ||
                       mt->subtype == MEDIASUBTYPE_YUY2 || mt->subtype == MEDIASUBTYPE_UYVY_ ||
                       mt->subtype == MEDIASUBTYPE_RGB24 || mt->subtype == MEDIASUBTYPE_RGB32 ||
                       mt->subtype == MEDIASUBTYPE_RGB565 || mt->subtype == MEDIASUBTYPE_RGB555 ||
                       mt->subtype == MEDIASUBTYPE_RGB8_);
            return ok ? S_OK : S_FALSE;
        }
        return S_OK;
    }
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        if (fmt_kind_ == 3) {
            /* Color Space Converter advertises 6 RGB output formats only when input is connected. */
            if (i < 0 || i >= 6 || !in_pin_ || !in_pin_->connected()) return VFW_S_NO_MORE_ITEMS;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) < 0) return VFW_S_NO_MORE_ITEMS;
            static const struct {
                const GUID *sub;
                WORD bitcount;
                DWORD comp;
                DWORD fmt_cb;
                DWORD masks[3];
            } kRgbTypes[6] = {
                { &MEDIASUBTYPE_ARGB32_, 32, 0, (DWORD)sizeof(VIDEOINFOHEADER_),        { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB32,   32, 0, (DWORD)sizeof(VIDEOINFOHEADER_),        { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB24,   24, 0, (DWORD)sizeof(VIDEOINFOHEADER_),        { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB565,  16, 3, (DWORD)sizeof(VIDEOINFOHEADER_) + 12,   { 0xf800, 0x07e0, 0x001f } },
                { &MEDIASUBTYPE_RGB555,  16, 3, (DWORD)sizeof(VIDEOINFOHEADER_) + 12,   { 0x7c00, 0x03e0, 0x001f } },
                { &MEDIASUBTYPE_RGB8_,    8, 0, (DWORD)sizeof(VIDEOINFOHEADER_) + 1024, { 0, 0, 0 } },
            };
            const auto &t = kRgbTypes[i];
            DWORD cb = t.fmt_cb > in_mt.cbFormat ? t.fmt_cb : in_mt.cbFormat;
            BYTE *pb = (BYTE *)co_zalloc(cb);
            if (!pb) { ds::mt_free(&in_mt); return E_OUTOFMEMORY; }
            if (in_mt.pbFormat && in_mt.cbFormat >= sizeof(VIDEOINFOHEADER_)) {
                DWORD copy_cb = in_mt.cbFormat < cb ? in_mt.cbFormat : cb;
                memcpy(pb, in_mt.pbFormat, copy_cb);
            }
            auto *vih = (VIDEOINFOHEADER_ *)pb;
            LONG w = vih->bmiHeader.biWidth > 0 ? vih->bmiHeader.biWidth : 320;
            LONG h = (vih->bmiHeader.biHeight != 0 && vih->bmiHeader.biHeight != INT32_MIN) ? vih->bmiHeader.biHeight : 240;
            LONG ah = h < 0 ? -h : h;
            uint64_t row_stride = 0, img_sz64 = 0;
            if (!tt_dib_size((uint64_t)(uint32_t)w, (uint64_t)(uint32_t)ah, t.bitcount, &row_stride, &img_sz64, UINT32_MAX)) {
                tt_CoTaskMemFree(pb);
                ds::mt_free(&in_mt);
                return E_FAIL;
            }
            DWORD img_sz = (DWORD)img_sz64;
            vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
            vih->bmiHeader.biWidth = w;
            vih->bmiHeader.biHeight = h;
            vih->bmiHeader.biBitCount = t.bitcount;
            vih->bmiHeader.biCompression = t.comp;
            vih->bmiHeader.biSizeImage = img_sz;
            vih->bmiHeader.biClrUsed = 0;
            vih->bmiHeader.biClrImportant = 0;
            if (t.comp == 3) memcpy(pb + sizeof(VIDEOINFOHEADER_), t.masks, 12);
            if (i == 5) {
                static const BYTE kPrefix[10][4] = {
                    { 0,0,0,0 }, { 0,0,128,0 }, { 0,128,0,0 }, { 0,128,128,0 }, { 128,0,0,0 },
                    { 128,0,128,0 }, { 128,128,0,0 }, { 192,192,192,0 }, { 192,220,192,0 }, { 240,202,166,0 }
                };
                static const BYTE kPat[6] = { 1, 51, 102, 153, 204, 254 };
                vih->bmiHeader.biClrUsed = 226;
                vih->bmiHeader.biClrImportant = 226;
                BYTE *pal = pb + sizeof(VIDEOINFOHEADER_);
                memset(pal, 0, 1024);
                memcpy(pal, kPrefix, sizeof(kPrefix));
                BYTE *q = pal + sizeof(kPrefix);
                for (int bi = 0; bi < 6; ++bi)
                    for (int gi = 0; gi < 6; ++gi)
                        for (int ri = 0; ri < 6; ++ri) {
                            q[0] = kPat[bi]; q[1] = kPat[gi]; q[2] = kPat[ri]; q[3] = 0; q += 4;
                        }
            }
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Video;
            mt->subtype = *t.sub;
            mt->bFixedSizeSamples = TRUE;
            mt->bTemporalCompression = in_mt.bTemporalCompression;
            mt->lSampleSize = img_sz;
            mt->formattype = FORMAT_VideoInfo;
            mt->cbFormat = cb;
            mt->pbFormat = pb;
            ds::mt_free(&in_mt);
            return S_OK;
        }
        if (fmt_kind_ == 6) {
            /* AVIDec advertises 9 standard video output formats only when input is connected. */
            if (i < 0 || i >= 9 || !in_pin_ || !in_pin_->connected()) return VFW_S_NO_MORE_ITEMS;
            static const struct {
                const GUID *sub;
                DWORD comp;
                WORD bpp;
                DWORD extra_cb;
                DWORD masks[3];
            } kAviDecTypes[9] = {
                { &MEDIASUBTYPE_CLJR_,  0x524a4c43u,  8, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_UYVY_,  0x59565955u, 16, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_YUY2,   0x32595559u, 16, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB32,  0,           32, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB24,  0,           24, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB565, 3,           16, 12, { 0xf800, 0x07e0, 0x001f } },
                { &MEDIASUBTYPE_RGB555, 0,           16, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_RGB8,   0,            8, 0,  { 0, 0, 0 } },
                { &MEDIASUBTYPE_I420,   0x30323449u, 12, 0,  { 0, 0, 0 } },
            };
            LONG w = 320, h = 240;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_ && in_pin_->ConnectionMediaType(&in_mt) >= 0) {
                const BITMAPINFOHEADER_ *ib = ds::mt_bih(&in_mt);
                if (ib && ib->biWidth > 0 && ib->biHeight != 0 && ib->biHeight != INT32_MIN &&
                    ib->biWidth <= 16384 && (ib->biHeight < 0 ? -ib->biHeight : ib->biHeight) <= 16384) {
                    w = ib->biWidth;
                    h = ib->biHeight;
                }
                ds::mt_free(&in_mt);
            }
            const auto &t = kAviDecTypes[i];
            DWORD cb = (DWORD)sizeof(VIDEOINFOHEADER_) + t.extra_cb;
            BYTE *pb = (BYTE *)co_zalloc(cb);
            if (!pb) return E_OUTOFMEMORY;
            auto *vih = (VIDEOINFOHEADER_ *)pb;
            LONG ah = h < 0 ? -h : h;
            uint64_t stride = 0, img_sz64 = 0;
            if (!tt_dib_size((uint64_t)(uint32_t)w, (uint64_t)(uint32_t)ah, t.bpp, &stride, &img_sz64, UINT32_MAX)) {
                tt_CoTaskMemFree(pb);
                return E_FAIL;
            }
            DWORD img_sz = (DWORD)img_sz64;
            vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
            vih->bmiHeader.biWidth = w;
            vih->bmiHeader.biHeight = h;
            vih->bmiHeader.biPlanes = 0;
            vih->bmiHeader.biBitCount = t.bpp;
            vih->bmiHeader.biCompression = t.comp;
            vih->bmiHeader.biSizeImage = img_sz;
            if (t.extra_cb == 12) memcpy(pb + sizeof(VIDEOINFOHEADER_), t.masks, 12);
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Video;
            mt->subtype = *t.sub;
            mt->bFixedSizeSamples = TRUE;
            mt->lSampleSize = img_sz;
            mt->formattype = FORMAT_VideoInfo;
            mt->cbFormat = cb;
            mt->pbFormat = pb;
            return S_OK;
        }
        if (fmt_kind_ == 8) {
            /* AudioRecord advertises standard PCM WAVEFORMATEX formats (with SetFormat choice first). */
            static const struct { WORD ch, bits; DWORD rate; } kRecFmts[4] = {
                { 2, 16, 44100 }, { 1, 16, 44100 }, { 2, 16, 22050 }, { 1, 8, 11025 }
            };
            if (i < 0 || i >= 4) return VFW_S_NO_MORE_ITEMS;
            bool has_rec_fmt = false;
            WAVEFORMATEX_DS rec_fmt_snap{};
            {
                tt::ScopedLock l(filter_->lock_);
                has_rec_fmt = rec_fmt_set_;
                rec_fmt_snap = rec_fmt_;
            }
            BYTE *pb = (BYTE *)co_zalloc(sizeof(WAVEFORMATEX_DS));
            if (!pb) return E_OUTOFMEMORY;
            auto *wf = (WAVEFORMATEX_DS *)pb;
            if (has_rec_fmt && i == 0) {
                *wf = rec_fmt_snap;
            } else {
                int idx = i;
                if (has_rec_fmt) {
                    int match = -1;
                    for (int k = 0; k < 4; ++k) {
                        if (kRecFmts[k].ch == rec_fmt_snap.nChannels && kRecFmts[k].bits == rec_fmt_snap.wBitsPerSample &&
                            kRecFmts[k].rate == rec_fmt_snap.nSamplesPerSec) { match = k; break; }
                    }
                    int cur = 0;
                    for (int k = 0; k < 4; ++k) {
                        if (k == match) continue;
                        if (++cur == i) { idx = k; break; }
                    }
                }
                wf->wFormatTag = 1;
                wf->nChannels = kRecFmts[idx].ch;
                wf->nSamplesPerSec = kRecFmts[idx].rate;
                wf->wBitsPerSample = kRecFmts[idx].bits;
                wf->nBlockAlign = (WORD)(wf->nChannels * wf->wBitsPerSample / 8);
                wf->nAvgBytesPerSec = wf->nSamplesPerSec * wf->nBlockAlign;
            }
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Audio;
            mt->subtype = MEDIASUBTYPE_PCM;
            mt->bFixedSizeSamples = TRUE;
            mt->lSampleSize = wf->nBlockAlign ? wf->nBlockAlign : 1;
            mt->formattype = kFORMAT_WaveFormatEx;
            mt->cbFormat = sizeof(WAVEFORMATEX_DS);
            mt->pbFormat = pb;
            return S_OK;
        }
        if (fmt_kind_ == 11) {
            /* CMpegVideoCodec advertises all 9 standard output formats matching Windows mpeg2data/quartz. */
            static const struct {
                const GUID *sub;
                WORD bpp;
                DWORD comp;
                DWORD extra_cb;
                DWORD masks[3];
                DWORD clr_used;
            } kMpegVidTypes[9] = {
                { &MEDIASUBTYPE_YV12,   12, 0x32315659u, 0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_Y41P_,  12, 0x50313459u, 0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_YUY2,   16, 0x32595559u, 0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_UYVY_,  16, 0x59565955u, 0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_RGB24,  24, 0,           0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_RGB32,  32, 0,           0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_RGB565, 16, 3,           12, { 0xf800, 0x07e0, 0x001f }, 0 },
                { &MEDIASUBTYPE_RGB555, 16, 0,           0,  { 0, 0, 0 }, 0 },
                { &MEDIASUBTYPE_RGB8,    8, 0,           0,  { 0, 0, 0 }, 0x100 },
            };
            if (i < 0 || i >= 9 || !in_pin_ || !in_pin_->connected()) return VFW_S_NO_MORE_ITEMS;
            LONG w = 320, h = 240, xppm = 0, yppm = 0;
            REFERENCE_TIME avg_time = 400000;
            RECT rc_src{}, rc_dst{};
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_ && in_pin_->ConnectionMediaType(&in_mt) >= 0) {
                const BITMAPINFOHEADER_ *ib = ds::mt_bih(&in_mt);
                if (ib && ib->biWidth > 0 && ib->biHeight != 0 && ib->biHeight != INT32_MIN &&
                    ib->biWidth <= 16384 && (ib->biHeight < 0 ? -ib->biHeight : ib->biHeight) <= 16384) {
                    w = ib->biWidth;
                    h = ib->biHeight;
                    xppm = ib->biXPelsPerMeter;
                    yppm = ib->biYPelsPerMeter;
                }
                if (in_mt.pbFormat && in_mt.cbFormat >= sizeof(VIDEOINFOHEADER_) &&
                    (in_mt.formattype == FORMAT_VideoInfo || in_mt.formattype == FORMAT_MPEGVideo)) {
                    const auto *iv = (const VIDEOINFOHEADER_ *)in_mt.pbFormat;
                    rc_src = iv->rcSource;
                    rc_dst = iv->rcTarget;
                    if (iv->AvgTimePerFrame > 0) avg_time = iv->AvgTimePerFrame;
                }
                ds::mt_free(&in_mt);
            }
            const auto &t = kMpegVidTypes[i];
            DWORD cb = (DWORD)sizeof(VIDEOINFOHEADER_) + t.extra_cb;
            BYTE *pb = (BYTE *)co_zalloc(cb);
            if (!pb) return E_OUTOFMEMORY;
            auto *vih = (VIDEOINFOHEADER_ *)pb;
            LONG ah = h < 0 ? -h : h;
            DWORD img_sz = (DWORD)((uint64_t)(uint32_t)w * (uint64_t)(uint32_t)ah * t.bpp / 8u);
            vih->rcSource = rc_src;
            vih->rcTarget = rc_dst;
            vih->dwBitRate = img_sz * 8u * 25u;
            vih->AvgTimePerFrame = avg_time;
            vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
            vih->bmiHeader.biWidth = w;
            vih->bmiHeader.biHeight = h;
            vih->bmiHeader.biPlanes = 1;
            vih->bmiHeader.biBitCount = t.bpp;
            vih->bmiHeader.biCompression = t.comp;
            vih->bmiHeader.biSizeImage = img_sz;
            vih->bmiHeader.biXPelsPerMeter = xppm;
            vih->bmiHeader.biYPelsPerMeter = yppm;
            vih->bmiHeader.biClrUsed = t.clr_used;
            if (t.extra_cb == 12) memcpy(pb + sizeof(VIDEOINFOHEADER_), t.masks, 12);
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Video;
            mt->subtype = *t.sub;
            mt->bFixedSizeSamples = TRUE;
            mt->lSampleSize = img_sz;
            mt->formattype = FORMAT_VideoInfo;
            mt->cbFormat = cb;
            mt->pbFormat = pb;
            return S_OK;
        }
        if (fmt_kind_ == 9 || fmt_kind_ == 10) {
            /* CMpegAudioCodec (2 types: 16-bit, 8-bit) and MPEGLayer3Decoder (1 type: 16-bit), only when input connected. */
            int max_n = (fmt_kind_ == 9) ? 2 : 1;
            if (i < 0 || i >= max_n || !in_pin_ || !in_pin_->connected()) return VFW_S_NO_MORE_ITEMS;
            WORD ch = 2;
            DWORD rate = 44100;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_ && in_pin_->ConnectionMediaType(&in_mt) >= 0) {
                if (in_mt.formattype == kFORMAT_WaveFormatEx && in_mt.pbFormat && in_mt.cbFormat >= 16) {
                    const auto *iwf = (const WAVEFORMATEX_DS *)in_mt.pbFormat;
                    if (iwf->nChannels > 0 && iwf->nChannels <= 8) ch = iwf->nChannels;
                    if (iwf->nSamplesPerSec > 0) rate = iwf->nSamplesPerSec;
                }
                ds::mt_free(&in_mt);
            }
            BYTE *pb = (BYTE *)co_zalloc(sizeof(WAVEFORMATEX_DS));
            if (!pb) return E_OUTOFMEMORY;
            auto *wf = (WAVEFORMATEX_DS *)pb;
            wf->wFormatTag = 1;
            wf->nChannels = ch;
            wf->nSamplesPerSec = rate;
            wf->wBitsPerSample = (i == 0) ? 16 : 8;
            wf->nBlockAlign = (WORD)(wf->nChannels * wf->wBitsPerSample / 8);
            wf->nAvgBytesPerSec = wf->nSamplesPerSec * wf->nBlockAlign;
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Audio;
            mt->subtype = MEDIASUBTYPE_PCM;
            mt->bFixedSizeSamples = TRUE;
            mt->lSampleSize = (fmt_kind_ == 10) ? 2304 : wf->nBlockAlign;
            mt->formattype = kFORMAT_WaveFormatEx;
            mt->cbFormat = sizeof(WAVEFORMATEX_DS);
            mt->pbFormat = pb;
            return S_OK;
        }
        if (fmt_kind_ == 12) {
            /* AVICo advertises no output media types until its input pin is connected. */
            if (i != 0 || !in_pin_) return VFW_S_NO_MORE_ITEMS;
            AM_MEDIA_TYPE in_mt{};
            if (in_pin_->ConnectionMediaType(&in_mt) < 0) return VFW_S_NO_MORE_ITEMS;
            LONG w = 320, h = 240;
            const BITMAPINFOHEADER_ *ib = ds::mt_bih(&in_mt);
            if (ib && ib->biWidth > 0 && ib->biHeight != 0 && ib->biHeight != INT32_MIN &&
                ib->biWidth <= 16384 && (ib->biHeight < 0 ? -ib->biHeight : ib->biHeight) <= 16384) {
                w = ib->biWidth;
                h = ib->biHeight;
            }
            ds::mt_free(&in_mt);
            DWORD fcc = fcc_ptr_ ? __atomic_load_n(fcc_ptr_, __ATOMIC_ACQUIRE) : 0;
            BYTE *pb = (BYTE *)co_zalloc(sizeof(VIDEOINFOHEADER_));
            if (!pb) return E_OUTOFMEMORY;
            auto *vih = (VIDEOINFOHEADER_ *)pb;
            LONG ah = h < 0 ? -h : h;
            vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
            vih->bmiHeader.biWidth = w;
            vih->bmiHeader.biHeight = h;
            vih->bmiHeader.biPlanes = 1;
            vih->bmiHeader.biBitCount = 24;
            vih->bmiHeader.biCompression = fcc;
            vih->bmiHeader.biSizeImage = (DWORD)((uint64_t)(uint32_t)w * (uint64_t)(uint32_t)ah * 3u);
            memset(mt, 0, sizeof(*mt));
            mt->majortype = MEDIATYPE_Video;
            mt->subtype = fcc ? GUID{ fcc, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } } : MEDIASUBTYPE_RGB24;
            mt->bFixedSizeSamples = FALSE;
            mt->bTemporalCompression = TRUE;
            mt->lSampleSize = vih->bmiHeader.biSizeImage;
            mt->formattype = FORMAT_VideoInfo;
            mt->cbFormat = sizeof(VIDEOINFOHEADER_);
            mt->pbFormat = pb;
            return S_OK;
        }
        if (fmt_kind_ == 13) {
            if (!in_pin_ || !in_pin_->connected() || i < 0) return VFW_S_NO_MORE_ITEMS;
            if (i == 0) return in_pin_->ConnectionMediaType(mt) >= 0 ? S_OK : VFW_S_NO_MORE_ITEMS;
            IPin_ *up = nullptr;
            if (in_pin_->ConnectedTo(&up) < 0 || !up) return VFW_S_NO_MORE_ITEMS;
            IEnumMediaTypes_ *em = nullptr;
            HRESULT hr = VFW_S_NO_MORE_ITEMS;
            if (up->EnumMediaTypes(&em) >= 0 && em) {
                if (i == 1 || em->Skip((ULONG)(i - 1)) == S_OK) {
                    AM_MEDIA_TYPE *t = nullptr;
                    ULONG got = 0;
                    if (em->Next(1, &t, &got) == S_OK && got == 1 && t) {
                        hr = ds::mt_copy(mt, t);
                        ds::mt_delete(t);
                    }
                }
                em->Release();
            }
            up->Release();
            return hr;
        }
        if (i != 0) return VFW_S_NO_MORE_ITEMS;
        if (major_ == GUID_NULL_) {
            /* SmartTee / passthrough output pins advertise the connected input pin's media type. */
            if (!in_pin_) return VFW_S_NO_MORE_ITEMS;
            HRESULT hr = in_pin_->ConnectionMediaType(mt);
            return hr >= 0 ? S_OK : VFW_S_NO_MORE_ITEMS;
        }
        memset(mt, 0, sizeof(*mt));
        mt->majortype = major_;
        mt->subtype = sub_;
        mt->bFixedSizeSamples = TRUE;
        if (fmt_kind_ == 7) mt->lSampleSize = 1;
        return S_OK;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (fmt_kind_ == 7) { *out = nullptr; return E_NOINTERFACE; }
        if (fmt_kind_ == 13) {
            if (iid == IID_IAMStreamControl_) { AddRef(); *out = static_cast<IAMStreamControl_ *>(&stream_ctrl_); return S_OK; }
            *out = nullptr;
            return E_NOINTERFACE;
        }
        if (fmt_kind_ == 8) {
            if (iid == IID_IAMBufferNegotiation_) { AddRef(); *out = static_cast<IAMBufferNegotiation_ *>(&buf_neg_); return S_OK; }
            if (iid == IID_IKsPropertySet_) { AddRef(); *out = static_cast<IKsPropertySet_ *>(&ks_prop_); return S_OK; }
            if (iid == IID_IAMStreamConfig_) { AddRef(); *out = static_cast<IAMStreamConfig_ *>(&stream_cfg_); return S_OK; }
        }
        if (iid == IID_IMediaSeeking && seeking_.pin_) { AddRef(); *out = &seeking_; return S_OK; }
        if (iid == IID_IMediaPosition && seeking_.pin_) { AddRef(); *out = &position_; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI GenericOutStreamCtrl::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI GenericOutStreamCtrl::AddRef() { return pin_->AddRef(); }
ULONG WINAPI GenericOutStreamCtrl::Release() { return pin_->Release(); }
HRESULT WINAPI GenericOutStreamCtrl::StartAt(const REFERENCE_TIME *st, DWORD cookie) { return sc_.start_at(pin_->filter_->lock_, st, cookie); }
HRESULT WINAPI GenericOutStreamCtrl::StopAt(const REFERENCE_TIME *sp, BOOL extra, DWORD cookie) { return sc_.stop_at(pin_->filter_->lock_, sp, extra, cookie); }
HRESULT WINAPI GenericOutStreamCtrl::GetInfo(void *info) { return sc_.get_info(pin_->filter_->lock_, info); }
HRESULT WINAPI GenericOutBufNeg::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI GenericOutBufNeg::AddRef() { return pin_->AddRef(); }
ULONG WINAPI GenericOutBufNeg::Release() { return pin_->Release(); }
HRESULT WINAPI GenericOutBufNeg::SuggestAllocatorProperties(const ALLOCATOR_PROPERTIES *pprop)
{
    ALLOCATOR_PROPERTIES prop{};
    if (!pprop || !tt_mem_readable(pprop, sizeof(*pprop)) || !tt_peek_copy(&prop, pprop, sizeof(prop))) return E_POINTER;
    tt::ScopedLock l(pin_->filter_->lock_);
    pin_->rec_alloc_ = prop;
    pin_->rec_alloc_set_ = true;
    return S_OK;
}
HRESULT WINAPI GenericOutBufNeg::GetAllocatorProperties(ALLOCATOR_PROPERTIES *pprop)
{
    if (!pprop || !tt_mem_writable(pprop, sizeof(*pprop))) return E_POINTER;
    std::shared_ptr<IMemAllocator_> a;
    ALLOCATOR_PROPERTIES fallback{};
    bool conn = false;
    {
        tt::ScopedLock l(pin_->filter_->lock_);
        conn = pin_->connected();
        if (conn) {
            if (pin_->alloc_) a = pin_->rec_alloc_ref_;
            if (!a) pin_->buffer_props(&fallback);
        }
    }
    if (!conn) return E_FAIL;
    if (a) return a->GetProperties(pprop);
    *pprop = fallback;
    return S_OK;
}
HRESULT WINAPI GenericOutKsProp::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI GenericOutKsProp::AddRef() { return pin_->AddRef(); }
ULONG WINAPI GenericOutKsProp::Release() { return pin_->Release(); }
HRESULT WINAPI GenericOutKsProp::Get(const GUID &set, DWORD id, void *, DWORD, void *data, DWORD cb, DWORD *ret)
{
    if (!tt_mem_readable(&set, sizeof(GUID)) || !ret || !tt_mem_writable(ret, sizeof(*ret))) return E_POINTER;
    if (set == AMPROPSETID_Pin_ && id == 0 /* AMPROPERTY_PIN_CATEGORY */) {
        *ret = sizeof(GUID);
        if (cb < sizeof(GUID)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
        if (!data || !tt_mem_writable(data, sizeof(GUID))) return E_POINTER;
        memcpy(data, &PIN_CATEGORY_CAPTURE_, sizeof(GUID));
        return S_OK;
    }
    return (HRESULT)0x80070492 /* E_PROP_SET_UNSUPPORTED */;
}
HRESULT WINAPI GenericOutKsProp::QuerySupported(const GUID &set, DWORD id, DWORD *sup)
{
    if (!tt_mem_readable(&set, sizeof(GUID)) || !sup || !tt_mem_writable(sup, sizeof(*sup))) return E_POINTER;
    if (set == AMPROPSETID_Pin_ && id == 0) { *sup = 1; return S_OK; }
    *sup = 0;
    return (HRESULT)0x80070492;
}
HRESULT WINAPI GenericOutStreamCfg::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI GenericOutStreamCfg::AddRef() { return pin_->AddRef(); }
ULONG WINAPI GenericOutStreamCfg::Release() { return pin_->Release(); }
HRESULT WINAPI GenericOutStreamCfg::SetFormat(AM_MEDIA_TYPE *pmt)
{
    if (!pmt || !tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
    if (pmt->majortype != MEDIATYPE_Audio || pmt->subtype != MEDIASUBTYPE_PCM ||
        pmt->formattype != kFORMAT_WaveFormatEx || !pmt->pbFormat || pmt->cbFormat < 16)
        return (HRESULT)0x80040200 /* VFW_E_INVALIDMEDIATYPE */;
    WAVEFORMATEX_DS wf{};
    size_t copy_cb = pmt->cbFormat < sizeof(wf) ? pmt->cbFormat : sizeof(wf);
    if (!tt_mem_readable(pmt->pbFormat, copy_cb)) return (HRESULT)0x80040200;
    memcpy(&wf, pmt->pbFormat, copy_cb);
    if (wf.wFormatTag != 1 || wf.nChannels < 1 || wf.nChannels > 2 || !wf.nSamplesPerSec)
        return (HRESULT)0x80040200;
    tt::ScopedLock l(pin_->filter_->lock_);
    pin_->rec_fmt_ = wf;
    pin_->rec_fmt_set_ = true;
    return S_OK;
}
HRESULT WINAPI GenericOutStreamCfg::GetFormat(AM_MEDIA_TYPE **ppmt)
{
    if (!ppmt || !tt_mem_writable(ppmt, sizeof(*ppmt))) return E_POINTER;
    *ppmt = nullptr;
    auto *m = (AM_MEDIA_TYPE *)ds::co_alloc(sizeof(AM_MEDIA_TYPE));
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = pin_->get_type(0, m);
    if (hr < 0) { ds::mt_delete(m); return hr; }
    *ppmt = m;
    return S_OK;
}
HRESULT WINAPI GenericOutStreamCfg::GetNumberOfCapabilities(int *piCount, int *piSize)
{
    if (!piCount || !piSize || !tt_mem_writable(piCount, sizeof(*piCount)) || !tt_mem_writable(piSize, sizeof(*piSize)))
        return E_POINTER;
    *piCount = 4;
    *piSize = (int)sizeof(AUDIO_STREAM_CONFIG_CAPS_);
    return S_OK;
}
HRESULT WINAPI GenericOutStreamCfg::GetStreamCaps(int iIndex, AM_MEDIA_TYPE **ppmt, BYTE *pSCC)
{
    if (!ppmt || !pSCC || !tt_mem_writable(ppmt, sizeof(*ppmt)) || !tt_mem_writable(pSCC, sizeof(AUDIO_STREAM_CONFIG_CAPS_)))
        return E_POINTER;
    *ppmt = nullptr;
    if (iIndex < 0) return E_INVALIDARG;
    if (iIndex >= 4) return S_FALSE;
    auto *m = (AM_MEDIA_TYPE *)ds::co_alloc(sizeof(AM_MEDIA_TYPE));
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = pin_->get_type(iIndex, m);
    if (hr < 0) { ds::mt_delete(m); return hr; }
    AUDIO_STREAM_CONFIG_CAPS_ caps{};
    caps.guid = MEDIATYPE_Audio;
    caps.MinimumChannels = 1;
    caps.MaximumChannels = 2;
    caps.ChannelsGranularity = 1;
    caps.MinimumBitsPerSample = 8;
    caps.MaximumBitsPerSample = 16;
    caps.BitsPerSampleGranularity = 8;
    caps.MinimumSampleFrequency = 11025;
    caps.MaximumSampleFrequency = 44100;
    caps.SampleFrequencyGranularity = 11025;
    memcpy(pSCC, &caps, sizeof(caps));
    *ppmt = m;
    return S_OK;
}

class SafeBaseFilter : public ds::BaseFilter {
public:
    explicit SafeBaseFilter(const GUID &clsid) : ds::BaseFilter(clsid) {}
    HRESULT inner_qi(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        return ds::BaseFilter::inner_qi(g, out);
    }
};

class FilterMiscFlagsTearOff final : public IAMFilterMiscFlags_ {
public:
    tt::IUnknown *outer_;
    ULONG flags_;
    FilterMiscFlagsTearOff(tt::IUnknown *o, ULONG f) : outer_(o), flags_(f) {}
    DS_DELEGATE_UNKNOWN(outer_)
    ULONG WINAPI GetMiscFlags() override { return flags_; }
};

class FilterPersistPropBagTearOff final : public IPersistPropertyBag_ {
public:
    tt::IUnknown *outer_;
    GUID clsid_;
    const WCHAR *prop_name_;
    VARTYPE prop_vt_;
    DWORD *fcc_out_;
    FilterPersistPropBagTearOff(tt::IUnknown *o, const GUID &c, const WCHAR *prop,
                                VARTYPE vt = VT_EMPTY, DWORD *fcc_out = nullptr)
        : outer_(o), clsid_(c), prop_name_(prop), prop_vt_(vt), fcc_out_(fcc_out) {}
    DS_DELEGATE_UNKNOWN(outer_)
    HRESULT WINAPI GetClassID(GUID *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        *id = clsid_;
        return S_OK;
    }
    HRESULT WINAPI InitNew() override { return S_OK; }
    HRESULT WINAPI Load(IPropertyBag_ *bag, tt::IUnknown *err) override
    {
        if (!tt_probe_com_slots(bag, { 3 })) return E_POINTER;
        if (prop_name_) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = prop_vt_;
            HRESULT hr;
            { tt::AppCall app; hr = bag->Read(prop_name_, &v, err); }
            if (hr >= 0 && fcc_out_ && v.vt == VT_BSTR && v.bstrVal) {
                std::u16string s;
                if (safe_read_wstr(v.bstrVal, 16, &s) && s.size() >= 4) {
                    DWORD fcc = (DWORD)(BYTE)s[0] | ((DWORD)(BYTE)s[1] << 8) |
                                ((DWORD)(BYTE)s[2] << 16) | ((DWORD)(BYTE)s[3] << 24);
                    __atomic_store_n(fcc_out_, fcc, __ATOMIC_RELEASE);
                }
            }
            tt_VariantClear(&v);
        }
        return S_OK;
    }
    HRESULT WINAPI Save(IPropertyBag_ *bag, BOOL, BOOL) override
    {
        if (!tt_probe_com_slots(bag, { 4 })) return E_POINTER;
        return S_OK;
    }
};

struct IMpegAudioDecoder_ : tt::IUnknown {
    virtual HRESULT WINAPI get_FrequencyDivider(ULONG *) = 0;
    virtual HRESULT WINAPI put_FrequencyDivider(ULONG) = 0;
    virtual HRESULT WINAPI get_DecoderAccuracy(ULONG *) = 0;
    virtual HRESULT WINAPI put_DecoderAccuracy(ULONG) = 0;
    virtual HRESULT WINAPI get_Stereo(ULONG *) = 0;
    virtual HRESULT WINAPI put_Stereo(ULONG) = 0;
    virtual HRESULT WINAPI get_DecoderWordSize(ULONG *) = 0;
    virtual HRESULT WINAPI put_DecoderWordSize(ULONG) = 0;
    virtual HRESULT WINAPI get_IntegerDecode(ULONG *) = 0;
    virtual HRESULT WINAPI put_IntegerDecode(ULONG) = 0;
    virtual HRESULT WINAPI get_DualMode(ULONG *) = 0;
    virtual HRESULT WINAPI put_DualMode(ULONG) = 0;
    virtual HRESULT WINAPI get_AudioFormat(void *) = 0;
};

class TransformFilter final : public SafeBaseFilter {
public:
    GenericInPin *in_;
    std::vector<GenericOutPin *> outs_;
    FilterMiscFlagsTearOff misc_;
    DWORD fcc_handler_ = 0;
    FilterPersistPropBagTearOff ppb_;
    struct PersistStreamTearOff final : ::IPersistStream_ {
        TransformFilter *owner_;
        explicit PersistStreamTearOff(TransformFilter *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *clsid) override { return owner_->GetClassID(clsid); }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI Save(void *pStm, BOOL) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
        {
            if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(*pcbSize))) return E_POINTER;
            *pcbSize = 0;
            return S_OK;
        }
    };
    struct MpegAudioDecTearOff final : IMpegAudioDecoder_ {
        TransformFilter *owner_;
        ULONG freq_div_ = 1;
        ULONG accuracy_ = 0;
        ULONG stereo_ = 2;
        ULONG word_size_ = 16;
        ULONG int_decode_ = 0;
        ULONG dual_mode_ = 0;
        explicit MpegAudioDecTearOff(TransformFilter *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI get_FrequencyDivider(ULONG *v) override { return locked_poke_field(owner_->lock_, freq_div_, v); }
        HRESULT WINAPI put_FrequencyDivider(ULONG v) override { if (v != 1 && v != 2 && v != 4) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); freq_div_ = v; return S_OK; }
        HRESULT WINAPI get_DecoderAccuracy(ULONG *v) override { return locked_poke_field(owner_->lock_, accuracy_, v); }
        HRESULT WINAPI put_DecoderAccuracy(ULONG v) override { if (v > 3) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); accuracy_ = v; return S_OK; }
        HRESULT WINAPI get_Stereo(ULONG *v) override { return locked_poke_field(owner_->lock_, stereo_, v); }
        HRESULT WINAPI put_Stereo(ULONG v) override { if (v != 1 && v != 2) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); stereo_ = v; return S_OK; }
        HRESULT WINAPI get_DecoderWordSize(ULONG *v) override { return locked_poke_field(owner_->lock_, word_size_, v); }
        HRESULT WINAPI put_DecoderWordSize(ULONG v) override { if (v != 8 && v != 16) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); word_size_ = v; return S_OK; }
        HRESULT WINAPI get_IntegerDecode(ULONG *v) override { return locked_poke_field(owner_->lock_, int_decode_, v); }
        HRESULT WINAPI put_IntegerDecode(ULONG v) override { if (v > 1) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); int_decode_ = v; return S_OK; }
        HRESULT WINAPI get_DualMode(ULONG *v) override { return locked_poke_field(owner_->lock_, dual_mode_, v); }
        HRESULT WINAPI put_DualMode(ULONG v) override { if (v > 2) return E_INVALIDARG; tt::ScopedLock l(owner_->lock_); dual_mode_ = v; return S_OK; }
        HRESULT WINAPI get_AudioFormat(void *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(MPEG1WAVEFORMAT_DS))) return E_POINTER;
            if (!owner_->in_ || !owner_->in_->connected()) return VFW_E_NOT_CONNECTED;
            AM_MEDIA_TYPE mt{};
            if (owner_->in_->ConnectionMediaType(&mt) < 0) return VFW_E_NOT_CONNECTED;
            MPEG1WAVEFORMAT_DS fmt{};
            if (mt.pbFormat && mt.cbFormat >= sizeof(MPEG1WAVEFORMAT_DS)) {
                memcpy(&fmt, mt.pbFormat, sizeof(fmt));
            } else if (mt.pbFormat && mt.cbFormat >= 16) {
                memcpy(&fmt.wfx, mt.pbFormat, mt.cbFormat < sizeof(WAVEFORMATEX_DS) ? mt.cbFormat : sizeof(WAVEFORMATEX_DS));
            } else {
                ds::mt_free(&mt);
                return E_FAIL;
            }
            ds::mt_free(&mt);
            memcpy(p, &fmt, sizeof(fmt));
            return S_OK;
        }
    };
    PersistStreamTearOff ps_{ this };
    MpegAudioDecTearOff mpeg_aud_dec_{ this };
    bool expose_misc_;
    bool expose_ppb_;
    bool expose_pstream_;
    bool flushing_ = false;
    bool need_keyframe_ = false;
    REFERENCE_TIME stream_pts_ = 0;
    DsRefPtr<ColorConvState> color_state_;
    /* AVI Decompressor: the VfW codec stays open from the first sample until Stop/disconnect/destroy so
     * inter-frame codecs keep their reference frames. vfw_mu_ is a leaf lock held only around codec calls. */
    typedef LONG_PTR (WINAPI *vfw_send_t)(void *, UINT, uintptr_t, uintptr_t);
    typedef LONG_PTR (WINAPI *vfw_close_t)(void *);
    pthread_mutex_t vfw_mu_ = PTHREAD_MUTEX_INITIALIZER;
    void *vfw_hic_ = nullptr;
    vfw_send_t vfw_send_ = nullptr;
    vfw_close_t vfw_close_ = nullptr;
    bool vfw_ex_ = false;               /* ICM_DECOMPRESSEX_* (source/target rects) instead of ICM_DECOMPRESS_* */
    std::vector<BYTE> vfw_in_;          /* input header + extradata/palette; biSizeImage set per frame */
    VIDEOINFOHEADER_ vfw_out_{};
    ICDECOMPRESSEX_DS vfw_ex_desc(DWORD flags, const void *src, void *dst) const
    {
        ICDECOMPRESSEX_DS ex{};
        ex.dwFlags = flags;
        ex.lpbiSrc = (const BITMAPINFOHEADER_ *)vfw_in_.data();
        ex.lpSrc = src;
        ex.lpbiDst = &vfw_out_.bmiHeader;
        ex.lpDst = dst;
        ex.xDst = vfw_out_.rcTarget.left;
        ex.yDst = vfw_out_.rcTarget.top;
        ex.dxDst = vfw_out_.rcTarget.right - vfw_out_.rcTarget.left;
        ex.dyDst = vfw_out_.rcTarget.bottom - vfw_out_.rcTarget.top;
        ex.xSrc = vfw_out_.rcSource.left;
        ex.ySrc = vfw_out_.rcSource.top;
        ex.dxSrc = vfw_out_.rcSource.right - vfw_out_.rcSource.left;
        ex.dySrc = vfw_out_.rcSource.bottom - vfw_out_.rcSource.top;
        return ex;
    }
    void vfw_close_locked()
    {
        if (!vfw_hic_) return;
        vfw_send_(vfw_hic_, vfw_ex_ ? 0x403fu /* ICM_DECOMPRESSEX_END */ : 0x400eu /* ICM_DECOMPRESS_END */, 0, 0);
        vfw_close_(vfw_hic_);
        vfw_hic_ = nullptr;
    }
    void vfw_close()
    {
        pthread_mutex_lock(&vfw_mu_);
        vfw_close_locked();
        pthread_mutex_unlock(&vfw_mu_);
    }
    /* ACM Wrapper: persistent msacm32 stream open across samples until Stop/disconnect/destroy. */
    typedef UINT (WINAPI *acm_open_t)(HANDLE *, HANDLE, const void *, const void *, const void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT (WINAPI *acm_close_t)(HANDLE, DWORD);
    typedef UINT (WINAPI *acm_hdr_t)(HANDLE, ACMSTREAMHEADER_DS *, DWORD);
    typedef UINT (WINAPI *acm_reset_t)(HANDLE, DWORD);
    pthread_mutex_t acm_mu_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE acm_has_ = nullptr;
    acm_close_t acm_close_fn_ = nullptr;
    acm_hdr_t acm_prep_fn_ = nullptr;
    acm_hdr_t acm_conv_fn_ = nullptr;
    acm_hdr_t acm_unprep_fn_ = nullptr;
    acm_reset_t acm_reset_fn_ = nullptr;
    std::vector<BYTE> acm_in_fmt_, acm_out_fmt_;
    bool acm_started_ = false;
    void acm_close_locked()
    {
        if (acm_has_ && acm_close_fn_) acm_close_fn_(acm_has_, 0);
        acm_has_ = nullptr;
        acm_in_fmt_.clear();
        acm_out_fmt_.clear();
        acm_started_ = false;
    }
    void acm_close()
    {
        pthread_mutex_lock(&acm_mu_);
        acm_close_locked();
        pthread_mutex_unlock(&acm_mu_);
    }
    bool acm_open_locked(const AM_MEDIA_TYPE &in_mt, const AM_MEDIA_TYPE &out_mt)
    {
        if (!in_mt.pbFormat || in_mt.cbFormat < 16 || !out_mt.pbFormat || out_mt.cbFormat < 16) return false;
        if (acm_has_ && acm_in_fmt_.size() == in_mt.cbFormat && acm_out_fmt_.size() == out_mt.cbFormat &&
            memcmp(acm_in_fmt_.data(), in_mt.pbFormat, in_mt.cbFormat) == 0 &&
            memcmp(acm_out_fmt_.data(), out_mt.pbFormat, out_mt.cbFormat) == 0)
            return true;
        acm_close_locked();
        auto fn_open = (acm_open_t)tt_builtin_lookup("msacm32", "acmStreamOpen");
        acm_close_fn_ = (acm_close_t)tt_builtin_lookup("msacm32", "acmStreamClose");
        acm_prep_fn_ = (acm_hdr_t)tt_builtin_lookup("msacm32", "acmStreamPrepareHeader");
        acm_conv_fn_ = (acm_hdr_t)tt_builtin_lookup("msacm32", "acmStreamConvert");
        acm_unprep_fn_ = (acm_hdr_t)tt_builtin_lookup("msacm32", "acmStreamUnprepareHeader");
        acm_reset_fn_ = (acm_reset_t)tt_builtin_lookup("msacm32", "acmStreamReset");
        if (!fn_open || !acm_close_fn_ || !acm_prep_fn_ || !acm_conv_fn_ || !acm_unprep_fn_)
            return false;
        HANDLE has = nullptr;
        if (fn_open(&has, nullptr, in_mt.pbFormat, out_mt.pbFormat, nullptr, 0, 0, 0) != 0 || !has)
            return false;
        acm_has_ = has;
        acm_in_fmt_.assign(in_mt.pbFormat, in_mt.pbFormat + in_mt.cbFormat);
        acm_out_fmt_.assign(out_mt.pbFormat, out_mt.pbFormat + out_mt.cbFormat);
        acm_started_ = false;
        return true;
    }
    /* FFmpeg avcodec state for CMpegAudioCodec, MPEGLayer3Decoder, and CMpegVideoCodec. */
    pthread_mutex_t mpeg_mu_ = PTHREAD_MUTEX_INITIALIZER;
#ifdef TT_HAVE_FFMPEG
    AVCodecContext *mpeg_ctx_ = nullptr;
    AVPacket *mpeg_pkt_ = nullptr;
    AVFrame *mpeg_frm_ = nullptr;
    SwsContext *mpeg_sws_ = nullptr;
    int mpeg_sws_sw_ = 0, mpeg_sws_sh_ = 0, mpeg_sws_sfmt_ = -1;
    int mpeg_sws_dw_ = 0, mpeg_sws_dh_ = 0, mpeg_sws_dfmt_ = -1;
    AVCodecID mpeg_id_ = AV_CODEC_ID_NONE;
    struct MpegBuf {
        uint8_t *p = nullptr;
        size_t n = 0;
        MpegBuf() = default;
        ~MpegBuf() { free(p); }
        MpegBuf(MpegBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
        MpegBuf &operator=(MpegBuf &&o) noexcept { if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
        MpegBuf(const MpegBuf &) = delete;
        MpegBuf &operator=(const MpegBuf &) = delete;
        bool alloc_zero(size_t bytes)
        {
            free(p); p = nullptr; n = 0;
            if (!bytes) return true;
            p = (uint8_t *)calloc(1, bytes);
            if (!p) return false;
            n = bytes;
            return true;
        }
    };
    MpegBuf mpeg_vbuf_;
    void mpeg_close_locked()
    {
        if (mpeg_sws_) { av.sws_freeContext(mpeg_sws_); mpeg_sws_ = nullptr; }
        mpeg_sws_sw_ = mpeg_sws_sh_ = mpeg_sws_dw_ = mpeg_sws_dh_ = 0;
        mpeg_sws_sfmt_ = mpeg_sws_dfmt_ = -1;
        if (mpeg_ctx_) av.avcodec_free_context(&mpeg_ctx_);
        if (mpeg_pkt_) av.av_packet_free(&mpeg_pkt_);
        if (mpeg_frm_) av.av_frame_free(&mpeg_frm_);
        mpeg_id_ = AV_CODEC_ID_NONE;
    }
    bool mpeg_open_locked(AVCodecID id)
    {
        if (mpeg_ctx_ && mpeg_id_ == id) return true;
        mpeg_close_locked();
        if (!tt_av_load()) return false;
        const AVCodec *codec = av.avcodec_find_decoder(id);
        if (!codec && id == AV_CODEC_ID_MPEG1VIDEO) codec = av.avcodec_find_decoder(AV_CODEC_ID_MPEG2VIDEO);
        if (!codec) return false;
        mpeg_ctx_ = av.avcodec_alloc_context3(codec);
        mpeg_pkt_ = av.av_packet_alloc();
        mpeg_frm_ = av.av_frame_alloc();
        if (!mpeg_ctx_ || !mpeg_pkt_ || !mpeg_frm_ || av.avcodec_open2(mpeg_ctx_, codec, nullptr) < 0) {
            mpeg_close_locked();
            return false;
        }
        mpeg_id_ = id;
        return true;
    }
    void mpeg_flush()
    {
        pthread_mutex_lock(&mpeg_mu_);
        if (mpeg_ctx_) av.avcodec_flush_buffers(mpeg_ctx_);
        pthread_mutex_unlock(&mpeg_mu_);
    }
    void mpeg_close()
    {
        pthread_mutex_lock(&mpeg_mu_);
        mpeg_close_locked();
        pthread_mutex_unlock(&mpeg_mu_);
    }
    bool mpeg_convert_video_locked(const AVFrame *f, const AM_MEDIA_TYPE &out_mt, MpegBuf *out)
    {
        static constexpr uint64_t kMaxMpegFrameBytes = 64ull * 1024ull * 1024ull;
        const BITMAPINFOHEADER_ *ob = ds::mt_bih(&out_mt);
        int dw = (ob && ob->biWidth > 0 && ob->biWidth <= 16384) ? (int)ob->biWidth : f->width;
        int dh = (ob && ob->biHeight != 0 && ob->biHeight != INT32_MIN) ? (ob->biHeight < 0 ? -(int)ob->biHeight : (int)ob->biHeight) : f->height;
        if (dw <= 0 || dw > 16384 || dh <= 0 || dh > 16384 || f->width <= 0 || f->height <= 0) return false;
        bool swap_uv = false, is_y41p = false, is_rgb = false;
        AVPixelFormat dfmt = AV_PIX_FMT_BGR0;
        int bpp = 4;
        if (out_mt.subtype == MEDIASUBTYPE_RGB32) { dfmt = AV_PIX_FMT_BGR0; bpp = 4; is_rgb = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_RGB24) { dfmt = AV_PIX_FMT_BGR24; bpp = 3; is_rgb = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_RGB565) { dfmt = AV_PIX_FMT_RGB565LE; bpp = 2; is_rgb = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_RGB555) { dfmt = AV_PIX_FMT_RGB555LE; bpp = 2; is_rgb = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_RGB8 || out_mt.subtype == MEDIASUBTYPE_RGB8_) { dfmt = AV_PIX_FMT_GRAY8; bpp = 1; is_rgb = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_YUY2) { dfmt = AV_PIX_FMT_YUYV422; bpp = 2; }
        else if (out_mt.subtype == MEDIASUBTYPE_UYVY_) { dfmt = AV_PIX_FMT_UYVY422; bpp = 2; }
        else if (out_mt.subtype == MEDIASUBTYPE_YV12) { dfmt = AV_PIX_FMT_YUV420P; swap_uv = true; }
        else if (out_mt.subtype == MEDIASUBTYPE_Y41P_) { dfmt = AV_PIX_FMT_YUV411P; is_y41p = true; }
        else { dfmt = AV_PIX_FMT_BGR0; bpp = 4; is_rgb = true; }
        uint64_t stride64 = 0, total64 = 0;
        size_t y41p_row = 0;
        int av_sz = 0;
        if (is_y41p) {
            av_sz = av.av_image_get_buffer_size(AV_PIX_FMT_YUV411P, dw, dh, 1);
            y41p_row = (size_t)((dw + 7) / 8) * 12u;
            uint64_t out_bytes = (uint64_t)y41p_row * (uint64_t)dh;
            if (av_sz <= 0 || (uint64_t)av_sz > kMaxMpegFrameBytes || out_bytes == 0 || out_bytes > kMaxMpegFrameBytes)
                return false;
            total64 = out_bytes;
        } else if (is_rgb) {
            if (!tt_dib_size((uint64_t)dw, (uint64_t)dh, (uint32_t)bpp * 8u, &stride64, &total64, kMaxMpegFrameBytes) ||
                stride64 > INT32_MAX)
                return false;
        } else {
            av_sz = av.av_image_get_buffer_size(dfmt, dw, dh, 1);
            if (av_sz <= 0 || (uint64_t)av_sz > kMaxMpegFrameBytes) return false;
            total64 = (uint64_t)av_sz;
        }
        if (mpeg_sws_ && (mpeg_sws_sw_ != f->width || mpeg_sws_sh_ != f->height || mpeg_sws_sfmt_ != f->format ||
                          mpeg_sws_dw_ != dw || mpeg_sws_dh_ != dh || mpeg_sws_dfmt_ != (int)dfmt)) {
            av.sws_freeContext(mpeg_sws_);
            mpeg_sws_ = nullptr;
        }
        if (!mpeg_sws_) {
            mpeg_sws_ = av.sws_getContext(f->width, f->height, (AVPixelFormat)f->format, dw, dh, dfmt, SWS_BILINEAR, nullptr, nullptr, nullptr);
            mpeg_sws_sw_ = f->width; mpeg_sws_sh_ = f->height; mpeg_sws_sfmt_ = f->format;
            mpeg_sws_dw_ = dw; mpeg_sws_dh_ = dh; mpeg_sws_dfmt_ = (int)dfmt;
        }
        if (!mpeg_sws_) return false;
        if (is_y41p) {
            if (mpeg_vbuf_.n < (size_t)av_sz && !mpeg_vbuf_.alloc_zero((size_t)av_sz)) return false;
            if (!out->alloc_zero((size_t)total64)) return false;
            uint8_t *pl[4] = {}; int ln[4] = {};
            av.av_image_fill_arrays(pl, ln, mpeg_vbuf_.p, AV_PIX_FMT_YUV411P, dw, dh, 1);
            tt_av_scale(mpeg_sws_, f->data, f->linesize, f->height, dfmt, dw, dh, pl, ln);
            for (int y = 0; y < dh; ++y) {
                const uint8_t *yr = pl[0] + (size_t)y * (size_t)ln[0];
                const uint8_t *ur = pl[1] + (size_t)y * (size_t)ln[1];
                const uint8_t *vr = pl[2] + (size_t)y * (size_t)ln[2];
                uint8_t *dr = out->p + (size_t)y * y41p_row;
                for (int x = 0; x < dw; x += 8) {
                    auto yp = [&](int o) { return (x + o < dw) ? yr[x + o] : (uint8_t)16; };
                    uint8_t u0 = ur[x / 4], v0 = vr[x / 4];
                    uint8_t u4 = (x + 4 < dw) ? ur[(x + 4) / 4] : u0;
                    uint8_t v4 = (x + 4 < dw) ? vr[(x + 4) / 4] : v0;
                    uint8_t *g = dr + (size_t)(x / 8) * 12u;
                    g[0] = u0; g[1] = yp(0); g[2] = v0; g[3] = yp(1);
                    g[4] = u4; g[5] = yp(2); g[6] = v4; g[7] = yp(3);
                    g[8] = yp(4); g[9] = yp(5); g[10] = yp(6); g[11] = yp(7);
                }
            }
            return true;
        }
        if (!out->alloc_zero((size_t)total64)) return false;
        uint8_t *pl[4] = {}; int ln[4] = {};
        if (is_rgb) {
            size_t stride = (size_t)stride64;
            bool bottom_up = !ob || ob->biHeight > 0;
            pl[0] = bottom_up ? (out->p + stride * (size_t)(dh - 1)) : out->p;
            ln[0] = bottom_up ? -(int)stride : (int)stride;
        } else {
            av.av_image_fill_arrays(pl, ln, out->p, dfmt, dw, dh, 1);
            if (swap_uv) { uint8_t *t = pl[1]; pl[1] = pl[2]; pl[2] = t; }
        }
        tt_av_scale(mpeg_sws_, f->data, f->linesize, f->height, dfmt, dw, dh, pl, ln);
        return true;
    }
#else
    void mpeg_flush() {}
    void mpeg_close() {}
#endif
    /* stream start: validated copy of the input format, ICOpen + DECOMPRESS(EX)_BEGIN once */
    bool vfw_open_locked(const VIDEOINFOHEADER_ &out)
    {
        typedef void *(WINAPI *icopen_t)(DWORD, DWORD, UINT);
        if (state_ == State_Stopped || !in_ || !vfw_format_copy(&in_->mt_, vfw_in_)) return false;
        auto fn_open = (icopen_t)tt_builtin_lookup("msvfw32", "ICOpen");
        vfw_send_ = (vfw_send_t)tt_builtin_lookup("msvfw32", "ICSendMessage");
        vfw_close_ = (vfw_close_t)tt_builtin_lookup("msvfw32", "ICClose");
        const auto *bi = (const BITMAPINFOHEADER_ *)vfw_in_.data();
        DWORD fcc = bi->biCompression ? bi->biCompression : in_->mt_.subtype.d1;
        if (!fn_open || !vfw_send_ || !vfw_close_ || !fcc) return false;
        vfw_hic_ = fn_open(0x63646976u /* 'vidc' */, fcc, 2 /* ICMODE_DECOMPRESS */);
        if (!vfw_hic_) return false;
        vfw_out_ = out;
        vfw_ex_ = has_nontrivial_rects(out);
        if (vfw_ex_) {
            ICDECOMPRESSEX_DS ex = vfw_ex_desc(0, nullptr, nullptr);
            vfw_send_(vfw_hic_, 0x403cu /* ICM_DECOMPRESSEX_BEGIN */, (uintptr_t)&ex, sizeof(ex));
        } else {
            vfw_send_(vfw_hic_, 0x400cu /* ICM_DECOMPRESS_BEGIN */, (uintptr_t)bi, (uintptr_t)&vfw_out_.bmiHeader);
        }
        return true;
    }
    void clear_color_pending()
    {
        DsRefPtr<ColorConvState> st;
        {
            tt::ScopedLock l(lock_);
            st = color_state_;
        }
        if (st) st->clear_pending();
    }
    void detach_color_alloc()
    {
        DsRefPtr<ColorConvState> st;
        {
            tt::ScopedLock l(lock_);
            st.swap(color_state_);
        }
        if (st) st->deactivate();
    }
    /* AudioRecord capture state: held samples while paused + streaming thread while running. */
    std::vector<IMediaSample_ *> rec_held_;
    HANDLE rec_thread_ = nullptr;
    std::vector<HANDLE> rec_detached_;

    /* shared by the filter and its worker (ref 2): a Pause detaches the worker, which may still be blocked in a
     * paused renderer's Receive, so the last of the two to let go closes the stop event and frees the context */
    struct RecThreadCtx {
        std::shared_ptr<IMemAllocator_> alloc;
        std::shared_ptr<IMemInputPin_> input;
        HANDLE stop_ev;
        std::atomic<int> ref{ 2 };
    };
    RecThreadCtx *rec_ctx_ = nullptr;
    static void rec_ctx_release(RecThreadCtx *ctx)
    {
        if (ctx->ref.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
        ds::w32.CloseHandle(ctx->stop_ev);
        delete ctx;
    }
    static void rec_thread_proc(void *arg)
    {
        auto *ctx = (RecThreadCtx *)arg;
        REFERENCE_TIME t = 0;
        constexpr REFERENCE_TIME kStep = 200000; /* 20ms */
        for (;;) {
            if (ds::w32.WaitForSingleObject(ctx->stop_ev, 20) == 0) break;
            IMediaSample_ *s = nullptr;
            HRESULT ghr = ctx->alloc->GetBuffer(&s, nullptr, nullptr, 4 /* AM_GBF_NOWAIT */);
            if (ghr == (HRESULT)0x80040211 /* VFW_E_NOT_COMMITTED */) break;
            if (ghr < 0 || !s) continue;
            BYTE *ptr = nullptr;
            LONG sz = s->GetSize();
            if (s->GetPointer(&ptr) >= 0 && ptr && sz > 0) memset(ptr, 0, (size_t)sz);
            s->SetActualDataLength(sz > 0 ? sz : 0);
            REFERENCE_TIME t1 = t + kStep;
            s->SetTime(&t, &t1);
            t = t1;
            HRESULT hr = ctx->input->Receive(s);
            s->Release();
            if (hr != S_OK) break;
        }
        rec_ctx_release(ctx);
    }
    /* decommit (Stop, destroy): decommit the allocator and wait for all workers (including any detached by Pause) */
    void rec_stop_worker(bool decommit)
    {
        HANDLE th = nullptr;
        RecThreadCtx *ctx = nullptr;
        std::shared_ptr<IMemAllocator_> a;
        std::vector<HANDLE> detached;
        {
            tt::ScopedLock l(lock_);
            th = rec_thread_; rec_thread_ = nullptr;
            ctx = rec_ctx_; rec_ctx_ = nullptr;
            if (decommit) {
                detached.swap(rec_detached_);
                if (!outs_.empty()) a = outs_[0]->rec_alloc_ref_;
            } else if (th) {
                rec_detached_.push_back(th);
                th = nullptr;
            }
        }
        if (ctx) ds::w32.SetEvent(ctx->stop_ev);
        if (a) a->Decommit();
        if (th) ds::thread_join(th);
        for (HANDLE d : detached) ds::thread_join(d);
        if (ctx) rec_ctx_release(ctx);
    }
    void rec_release_held()
    {
        std::vector<IMediaSample_ *> drop;
        {
            tt::ScopedLock l(lock_);
            drop.swap(rec_held_);
        }
        for (auto *s : drop) if (s) s->Release();
    }
    void rec_hold_all()
    {
        std::shared_ptr<IMemAllocator_> a;
        {
            tt::ScopedLock l(lock_);
            if (!outs_.empty()) a = outs_[0]->rec_alloc_ref_;
        }
        if (!a) return;
        std::vector<IMediaSample_ *> held;
        for (int k = 0; k < 16; ++k) {
            IMediaSample_ *s = nullptr;
            if (a->GetBuffer(&s, nullptr, nullptr, 4 /* AM_GBF_NOWAIT */) < 0 || !s) break;
            held.push_back(s);
        }
        if (!held.empty()) {
            tt::ScopedLock l(lock_);
            rec_held_.insert(rec_held_.end(), held.begin(), held.end());
        }
    }

    TransformFilter(const GUID &clsid, const GUID &in_major, const GUID &out_major, const GUID &out_sub,
                    int num_outs = 1, ULONG misc_flags = 0, const WCHAR *in_name = DSW("Input"),
                    const WCHAR *out_name0 = DSW("Output"), const WCHAR *out_name1 = DSW("Preview"),
                    const WCHAR *in_id = nullptr, const WCHAR *out_id0 = nullptr)
        : SafeBaseFilter(clsid), in_(nullptr), misc_(this, misc_flags),
          ppb_(this, clsid,
               clsid == CLSID_AudioRecord ? DSW("WaveInId") : clsid == CLSID_AVICo ? DSW("FccHandler") : nullptr,
               clsid == CLSID_AudioRecord ? VT_I4 : clsid == CLSID_AVICo ? VT_BSTR : VT_EMPTY,
               clsid == CLSID_AVICo ? &fcc_handler_ : nullptr),
          expose_misc_(misc_flags != 0),
          expose_ppb_(clsid == CLSID_AudioRecord || clsid == CLSID_AVICo || clsid == CLSID_ACMWrapper),
          expose_pstream_(clsid == CLSID_AudioRecord || clsid == CLSID_ACMWrapper)
    {
        uint8_t in_fk = (clsid == CLSID_AVIDec) ? 1 : (clsid == CLSID_Colour) ? 2 :
                        (clsid == CLSID_CMpegAudioCodec) ? 3 :
                        (clsid == CLSID_AVICo) ? 4 :
                        (clsid == CLSID_MPEGLayer3Decoder) ? 5 :
                        (clsid == CLSID_CMpegVideoCodec) ? 6 : 0;
        if (in_name) {
            in_ = new (std::nothrow) GenericInPin(this, in_name, in_major, in_id, 0, 0, in_fk,
                                                  clsid == CLSID_AVICo ? &fcc_handler_ : nullptr);
            if (in_) pins_.push_back(in_);
        }
        uint8_t fmt0 = (clsid == CLSID_Colour) ? 3 :
                       (clsid == CLSID_AVIDec) ? 6 : (clsid == CLSID_AudioRecord) ? 8 :
                       (clsid == CLSID_CMpegAudioCodec) ? 9 : (clsid == CLSID_MPEGLayer3Decoder) ? 10 :
                       (clsid == CLSID_CMpegVideoCodec) ? 11 : (clsid == CLSID_AVICo) ? 12 :
                       (clsid == CLSID_SmartTee) ? 13 : 0;
        for (int i = 0; i < num_outs; ++i) {
            const WCHAR *nm = (i == 0) ? out_name0 : out_name1;
            const WCHAR *oid = (i == 0) ? out_id0 : nullptr;
            uint8_t fk = (i == 0 || clsid == CLSID_SmartTee) ? fmt0 : 0;
            auto *op = new (std::nothrow) GenericOutPin(this, nm, in_, out_major, out_sub, oid, fk,
                                                        (i == 0 && clsid == CLSID_AVICo) ? &fcc_handler_ : nullptr);
            if (op) {
                outs_.push_back(op);
                pins_.push_back(op);
            }
        }
    }
    ~TransformFilter() override
    {
        pthread_mutex_destroy(&vfw_mu_);
        pthread_mutex_destroy(&acm_mu_);
        pthread_mutex_destroy(&mpeg_mu_);
    }
    void destroy() override
    {
        vfw_close();
        acm_close();
        mpeg_close();
        detach_color_alloc();
        clear_color_pending();
        if (clsid_ == CLSID_AudioRecord) {
            rec_stop_worker(true);
            rec_release_held();
        }
    }
    HRESULT intermediate() override
    {
        if ((clsid_ == CLSID_AudioRecord || clsid_ == CLSID_SmartTee) && state_ == State_Paused)
            return (HRESULT)0x00040268 /* VFW_S_CANT_CUE */;
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        clear_color_pending();
        if (clsid_ == CLSID_AudioRecord) {
            rec_stop_worker(true);
            rec_release_held();
        }
        flushing_ = false;
        need_keyframe_ = false;
        stream_pts_ = 0;
        HRESULT hr = SafeBaseFilter::Stop();
        vfw_close();   /* after state_ is Stopped: a Receive in flight can no longer reopen the codec */
        acm_close();
        mpeg_close();
        return hr;
    }
    HRESULT on_pause() override
    {
        if (clsid_ == CLSID_AVIDec && !outs_.empty() && outs_[0]->connected() && !outs_[0]->mt_.bFixedSizeSamples)
            return (HRESULT)0x80040212 /* VFW_E_SIZENOTSET */;
        return SafeBaseFilter::on_pause();
    }
    HRESULT WINAPI Pause() override
    {
        if (clsid_ == CLSID_AudioRecord) {
            rec_stop_worker(false);
            HRESULT hr = SafeBaseFilter::Pause();
            if (hr >= 0) rec_hold_all();
            return hr;
        }
        return SafeBaseFilter::Pause();
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        if (clsid_ == CLSID_AudioRecord) {
            HRESULT hr = SafeBaseFilter::Run(start);
            if (hr < 0) return hr;
            rec_release_held();
            std::shared_ptr<IMemAllocator_> a;
            std::shared_ptr<IMemInputPin_> inp;
            bool already = false;
            {
                tt::ScopedLock l(lock_);
                already = (rec_thread_ != nullptr);
                if (!already && !outs_.empty()) {
                    a = outs_[0]->rec_alloc_ref_;
                    inp = outs_[0]->rec_input_ref_;
                }
            }
            if (!already && a && inp) {
                ds::w32_load();
                HANDLE ev = ds::w32.CreateEventW(nullptr, TRUE, FALSE, nullptr);
                auto *ctx = ev ? new (std::nothrow) RecThreadCtx{ std::move(a), std::move(inp), ev } : nullptr;
                HANDLE th = ctx ? ds::thread_start(rec_thread_proc, ctx) : nullptr;
                if (th) {
                    bool keep = false, detached = false;
                    {
                        tt::ScopedLock l(lock_);
                        if (!rec_thread_ && state_ == State_Running) {
                            rec_ctx_ = ctx;
                            rec_thread_ = th;
                            keep = true;
                        } else if (state_ == State_Paused) {
                            rec_detached_.push_back(th);
                            detached = true;
                        }
                    }
                    if (!keep) {
                        ds::w32.SetEvent(ev);
                        if (!detached) ds::thread_join(th);
                        rec_ctx_release(ctx);
                    }
                } else {
                    delete ctx;
                    if (ev) ds::w32.CloseHandle(ev);
                }
            }
            return hr;
        }
        return SafeBaseFilter::Run(start);
    }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (expose_misc_ && iid == IID_IAMFilterMiscFlags) {
            AddRef();
            *out = static_cast<IAMFilterMiscFlags_ *>(&misc_);
            return S_OK;
        }
        if (expose_ppb_ && iid == IID_IPersistPropertyBag_) {
            AddRef();
            *out = static_cast<IPersistPropertyBag_ *>(&ppb_);
            return S_OK;
        }
        if (clsid_ == CLSID_CMpegAudioCodec && iid == IID_IMpegAudioDecoder_) {
            AddRef();
            *out = static_cast<IMpegAudioDecoder_ *>(&mpeg_aud_dec_);
            return S_OK;
        }
        if (expose_pstream_) {
            static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            if (iid == kIID_IPersistStream) {
                AddRef();
                *out = static_cast<PersistStreamTearOff *>(&ps_);
                return S_OK;
            }
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }

    static void copy_rgb_frame(const AM_MEDIA_TYPE &in_mt, const BYTE *src, LONG src_len,
                               const AM_MEDIA_TYPE &out_mt, BYTE *dst, LONG dst_len)
    {
        const BITMAPINFOHEADER_ *ib = ds::mt_bih(&in_mt);
        const BITMAPINFOHEADER_ *ob = ds::mt_bih(&out_mt);
        if (!ib || !ob || !src || !dst || src_len <= 0 || dst_len <= 0) return;
        LONG iw = ib->biWidth, ow = ob->biWidth;
        if (ib->biHeight == 0 || ib->biHeight == INT32_MIN || ob->biHeight == 0 || ob->biHeight == INT32_MIN) return;
        LONG ih = ib->biHeight < 0 ? -ib->biHeight : ib->biHeight;
        LONG oh = ob->biHeight < 0 ? -ob->biHeight : ob->biHeight;
        if (iw <= 0 || iw > 16384 || ih <= 0 || ih > 16384 || ow <= 0 || ow > 16384 || oh <= 0 || oh > 16384) return;
        LONG w = iw < ow ? iw : ow;
        LONG h = ih < oh ? ih : oh;
        int isub = colorconv_sub_idx(in_mt.subtype);
        int osub = colorconv_sub_idx(out_mt.subtype);
        if (isub < 0 || osub < 0) return;
        uint64_t ibpp = (isub == 0 || isub == 1) ? 4 : (isub == 2) ? 3 : (isub == 3 || isub == 4) ? 2 : 1;
        uint64_t obpp = (osub == 0 || osub == 1) ? 4 : (osub == 2) ? 3 : (osub == 3 || osub == 4) ? 2 : 1;
        uint64_t istride = 0, ostride = 0;
        if (!tt_dib_stride((uint64_t)(uint32_t)iw, (uint32_t)(ibpp * 8u), &istride) ||
            !tt_dib_stride((uint64_t)(uint32_t)ow, (uint32_t)(obpp * 8u), &ostride))
            return;
        uint64_t src_sz = (uint64_t)src_len;
        uint64_t dst_sz = (uint64_t)dst_len;
        bool in_bu = (ib->biHeight > 0);
        bool out_bu = (ob->biHeight > 0);
        for (LONG y = 0; y < h; ++y) {
            uint64_t sy = (uint64_t)(uint32_t)(in_bu ? (ih - 1 - y) : y);
            uint64_t dy = (uint64_t)(uint32_t)(out_bu ? (oh - 1 - y) : y);
            if ((sy + 1) * istride > src_sz || (dy + 1) * ostride > dst_sz) continue;
            const BYTE *sp = src + sy * istride;
            BYTE *dp = dst + dy * ostride;
            for (LONG x = 0; x < w; ++x) {
                BYTE r = 0, g = 0, b = 0, a = 0;
                if (ibpp == 4) { b = sp[0]; g = sp[1]; r = sp[2]; a = sp[3]; sp += 4; }
                else if (ibpp == 3) { b = sp[0]; g = sp[1]; r = sp[2]; sp += 3; }
                else if (isub == 3) { uint16_t v = (uint16_t)(sp[0] | (sp[1] << 8)); r = (BYTE)((v >> 8) & 0xf8); g = (BYTE)((v >> 3) & 0xfc); b = (BYTE)((v << 3) & 0xf8); sp += 2; }
                else if (isub == 4) { uint16_t v = (uint16_t)(sp[0] | (sp[1] << 8)); r = (BYTE)((v >> 7) & 0xf8); g = (BYTE)((v >> 2) & 0xf8); b = (BYTE)((v << 3) & 0xf8); sp += 2; }
                else { b = g = r = *sp++; }
                if (obpp == 4) { dp[0] = b; dp[1] = g; dp[2] = r; dp[3] = a; dp += 4; }
                else if (obpp == 3) { dp[0] = b; dp[1] = g; dp[2] = r; dp += 3; }
                else if (osub == 3) { uint16_t v = (uint16_t)(((r & 0xf8) << 8) | ((g & 0xfc) << 3) | (b >> 3)); dp[0] = (BYTE)v; dp[1] = (BYTE)(v >> 8); dp += 2; }
                else if (osub == 4) { uint16_t v = (uint16_t)(((r & 0xf8) << 7) | ((g & 0xf8) << 2) | (b >> 3)); dp[0] = (BYTE)v; dp[1] = (BYTE)(v >> 8); dp += 2; }
                else { *dp++ = (BYTE)((r * 30 + g * 59 + b * 11) / 100); }
            }
        }
    }

    HRESULT receive(ds::InputPin *, IMediaSample_ *s) override
    {
        if (state_ == State_Stopped) return VFW_E_WRONG_STATE;
        if (flushing_) return S_FALSE;
        if (!s || !tt_probe_com_slots(s, { 3, 11 })) return E_POINTER;
        if (clsid_ == CLSID_SmartTee) {
            HRESULT hr = S_OK;
            if (outs_.size() >= 1 && outs_[0]->connected_locked())
                hr = outs_[0]->deliver(s);
            if (outs_.size() >= 2 && outs_[1]->connected_locked()) {
                IMediaSample_ *copy = nullptr;
                /* AM_GBF_NOWAIT (4): SmartTee shares input's allocator; never self-deadlock on a 1-buffer allocator. */
                if (outs_[1]->get_buffer(&copy, 4 /* AM_GBF_NOWAIT */) >= 0 && copy) {
                    tt::CallRefs crefs;
                    crefs.hold(copy, [](void *x) { tt::com_release_safe(static_cast<IMediaSample_ *>(x)); });
                    BYTE *src_p = nullptr, *dst_p = nullptr;
                    LONG act = 0;
                    HRESULT ghr;
                    { tt::AppCall app; act = s->GetActualDataLength(); ghr = s->GetPointer(&src_p); }
                    LONG dst_sz = copy->GetSize();
                    if (act > dst_sz) act = dst_sz;
                    if (act > 0 && ghr >= 0 && copy->GetPointer(&dst_p) >= 0 && src_p && dst_p && tt_mem_readable(src_p, (size_t)act))
                        memcpy(dst_p, src_p, (size_t)act);
                    copy->SetActualDataLength(act > 0 ? act : 0);
                    copy->SetTime(nullptr, nullptr);
                    copy->SetMediaTime(nullptr, nullptr);
                    copy->SetDiscontinuity(FALSE);
                    BOOL preroll = FALSE, syncp = FALSE;
                    if (tt_probe_com_slots(s, { 9 })) { tt::AppCall app; preroll = (s->IsPreroll() == S_OK ? TRUE : FALSE); }
                    if (tt_probe_com_slots(s, { 7 })) { tt::AppCall app; syncp = (s->IsSyncPoint() == S_OK ? TRUE : FALSE); }
                    copy->SetPreroll(preroll);
                    copy->SetSyncPoint(syncp);
                    outs_[1]->deliver(copy);
                } else {
                    outs_[1]->deliver(s);
                }
            }
            return hr;
        }
        if (clsid_ == CLSID_Colour && !outs_.empty() && outs_[0]->connected_locked()) {
            if (!tt_probe_com_slots(s, { 3, 5, 7, 11, 13, 15, 17 })) return E_POINTER;
            GenericOutPin *op = outs_[0];
            AM_MEDIA_TYPE *in_dyn = nullptr;
            HRESULT mthr;
            { tt::AppCall app; mthr = s->GetMediaType(&in_dyn); }
            if (mthr == S_OK && in_dyn) {
                if (in_ && colorconv_validate_mt(in_dyn) == S_OK) {
                    AM_MEDIA_TYPE copy{}, old_mt{};
                    if (safe_mt_copy(&copy, in_dyn) >= 0) {
                        {
                            tt::ScopedLock l(lock_);
                            old_mt = in_->mt_;
                            in_->mt_ = copy;
                        }
                        ds::mt_free(&old_mt);
                    }
                }
                ds::mt_delete(in_dyn);
            }
            IMediaSample_ *out_s = nullptr;
            AM_MEDIA_TYPE *pre_dyn = nullptr;
            {
                DsRefPtr<ColorConvState> st;
                {
                    tt::ScopedLock l(lock_);
                    st = color_state_;
                }
                if (st) {
                    tt::ScopedLock l(st->mu);
                    out_s = st->pending; st->pending = nullptr;
                    pre_dyn = st->dyn_mt; st->dyn_mt = nullptr;
                }
            }
            if (pre_dyn) {
                AM_MEDIA_TYPE copy{}, old_mt{};
                if (safe_mt_copy(&copy, pre_dyn) >= 0) {
                    {
                        tt::ScopedLock l(lock_);
                        old_mt = op->mt_;
                        op->mt_ = copy;
                    }
                    ds::mt_free(&old_mt);
                }
                ds::mt_delete(pre_dyn);
            }
            if (!out_s) {
                HRESULT hr = op->get_buffer(&out_s);
                if (hr < 0 || !out_s) return hr < 0 ? hr : E_FAIL;
            }
            AM_MEDIA_TYPE *dyn = nullptr;
            if (out_s->GetMediaType(&dyn) == S_OK && dyn) {
                if (colorconv_validate_mt(dyn) == S_OK) {
                    AM_MEDIA_TYPE copy{}, old_mt{};
                    if (safe_mt_copy(&copy, dyn) >= 0) {
                        {
                            tt::ScopedLock l(lock_);
                            old_mt = op->mt_;
                            op->mt_ = copy;
                        }
                        ds::mt_free(&old_mt);
                    }
                }
                ds::mt_delete(dyn);
            }
            BYTE *src_p = nullptr, *dst_p = nullptr;
            LONG src_len;
            { tt::AppCall app; src_len = s->GetActualDataLength(); }
            LONG dst_cap = out_s->GetSize();
            LONG out_len = dst_cap > 0 ? dst_cap : 0;
            if (const BITMAPINFOHEADER_ *ob = ds::mt_bih(&op->mt_)) {
                LONG ow = ob->biWidth;
                LONG oh = (ob->biHeight != INT32_MIN && ob->biHeight < 0) ? -ob->biHeight : ob->biHeight;
                int osub = colorconv_sub_idx(op->mt_.subtype);
                uint64_t obpp = (osub == 0 || osub == 1) ? 4 : (osub == 2) ? 3 : (osub == 3 || osub == 4) ? 2 : 1;
                uint64_t ostride = 0, need = 0;
                if (ow > 0 && ow <= 16384 && oh > 0 && oh <= 16384 && osub >= 0 &&
                    tt_dib_size((uint64_t)(uint32_t)ow, (uint64_t)(uint32_t)oh, (uint32_t)(obpp * 8u), &ostride, &need, SIZE_MAX)) {
                    out_len = (dst_cap > 0 && need < (uint64_t)dst_cap) ? (LONG)need : (dst_cap > 0 ? dst_cap : 0);
                }
            }
            if (out_len > dst_cap) out_len = dst_cap > 0 ? dst_cap : 0;
            if (out_len > 0 && out_s->GetPointer(&dst_p) >= 0 && dst_p) {
                memset(dst_p, 0, (size_t)out_len);
                HRESULT ghr = E_FAIL;
                if (src_len > 0) { tt::AppCall app; ghr = s->GetPointer(&src_p); }
                if (src_len > 0 && ghr >= 0 && src_p && in_)
                    copy_rgb_frame(in_->mt_, src_p, src_len, op->mt_, dst_p, out_len);
            }
            out_s->SetActualDataLength(out_len);
            REFERENCE_TIME t0 = 0, t1 = 0;
            HRESULT thr;
            { tt::AppCall app; thr = s->GetTime(&t0, &t1); }
            if (thr == S_OK) out_s->SetTime(&t0, &t1);
            else if (thr == (HRESULT)0x00040270 /* VFW_S_NO_STOP_TIME */) { t1 = t0; out_s->SetTime(&t0, &t1); }
            LONGLONG mt0 = 0, mt1 = 0;
            HRESULT gmhr;
            { tt::AppCall app; gmhr = s->GetMediaTime(&mt0, &mt1); }
            if (gmhr == S_OK) out_s->SetMediaTime(&mt0, &mt1);
            HRESULT sphr, dhr;
            { tt::AppCall app; sphr = s->IsSyncPoint(); dhr = s->IsDiscontinuity(); }
            out_s->SetSyncPoint(sphr == S_OK ? TRUE : FALSE);
            out_s->SetPreroll(FALSE);
            out_s->SetDiscontinuity(dhr == S_OK ? TRUE : FALSE);
            HRESULT hr = op->deliver(out_s);
            out_s->Release();
            return hr;
        }
        if (clsid_ == CLSID_AVIDec && !outs_.empty() && outs_[0]->connected_locked()) {
            if (!tt_probe_com_slots(s, { 3, 5, 7, 9, 11, 15 })) return E_POINTER;
            GenericOutPin *op = outs_[0];
            IMediaSample_ *out_s = nullptr;
            HRESULT hr = op->get_buffer(&out_s);
            if (hr < 0 || !out_s) return hr < 0 ? hr : E_FAIL;
            AM_MEDIA_TYPE *dyn = nullptr;
            if (out_s->GetMediaType(&dyn) == S_OK && dyn) {
                AM_MEDIA_TYPE copy{}, old_mt{};
                if (safe_mt_copy(&copy, dyn) >= 0) {
                    {
                        tt::ScopedLock l(lock_);
                        old_mt = op->mt_;
                        op->mt_ = copy;
                    }
                    ds::mt_free(&old_mt);
                }
                ds::mt_delete(dyn);
            }
            BYTE *src_p = nullptr, *dst_p = nullptr;
            LONG src_len;
            { tt::AppCall app; src_len = s->GetActualDataLength(); }
            LONG dst_cap = out_s->GetSize();
            VIDEOINFOHEADER_ out_vh{};
            if (op->mt_.pbFormat && op->mt_.cbFormat >= sizeof(VIDEOINFOHEADER_))
                memcpy(&out_vh, op->mt_.pbFormat, sizeof(out_vh));
            LONG out_len = out_vh.bmiHeader.biSizeImage > 0 ? (LONG)out_vh.bmiHeader.biSizeImage : (LONG)op->mt_.lSampleSize;
            if (out_len > dst_cap) out_len = dst_cap;
            bool is_preroll, is_sync, is_disc;
            HRESULT ghr;
            {
                tt::AppCall app;
                is_preroll = (s->IsPreroll() == S_OK);
                is_sync = (s->IsSyncPoint() == S_OK);
                is_disc = (s->IsDiscontinuity() == S_OK);
                ghr = s->GetPointer(&src_p);
            }
            if (is_disc && !is_sync) need_keyframe_ = true;
            if (ghr >= 0 && out_s->GetPointer(&dst_p) >= 0 && src_p && dst_p) {
                DWORD flags = is_sync ? 0 : 0x08000000u /* ICDECOMPRESS_NOTKEYFRAME */;
                if (is_preroll) flags |= 0x20000000u /* ICDECOMPRESS_PREROLL */;
                pthread_mutex_lock(&vfw_mu_);
                /* a dynamic output format change restarts the codec with the new target */
                if (vfw_hic_ && memcmp(&vfw_out_, &out_vh, sizeof(out_vh))) vfw_close_locked();
                if (vfw_hic_ || vfw_open_locked(out_vh)) {
                    ((BITMAPINFOHEADER_ *)vfw_in_.data())->biSizeImage = (DWORD)(src_len > 0 ? src_len : 0);
                    if (vfw_ex_) {
                        ICDECOMPRESSEX_DS ex = vfw_ex_desc(flags, src_p, dst_p);
                        vfw_send_(vfw_hic_, 0x403eu /* ICM_DECOMPRESSEX */, (uintptr_t)&ex, sizeof(ex));
                    } else {
                        struct {
                            DWORD dwFlags;
                            const BITMAPINFOHEADER_ *lpbiInput;
                            const void *lpInput;
                            const BITMAPINFOHEADER_ *lpbiOutput;
                            void *lpOutput;
                            DWORD ckid;
                        } icd{};
                        icd.dwFlags = flags;
                        icd.lpbiInput = (const BITMAPINFOHEADER_ *)vfw_in_.data();
                        icd.lpInput = src_p;
                        icd.lpbiOutput = &vfw_out_.bmiHeader;
                        icd.lpOutput = dst_p;
                        vfw_send_(vfw_hic_, 0x400du /* ICM_DECOMPRESS */, (uintptr_t)&icd, sizeof(icd));
                    }
                }
                pthread_mutex_unlock(&vfw_mu_);
            }
            if (is_preroll || (need_keyframe_ && !is_sync)) {
                out_s->Release();
                return S_OK;
            }
            if (is_sync) need_keyframe_ = false;
            out_s->SetActualDataLength(out_len > 0 ? out_len : 0);
            REFERENCE_TIME t0 = 0, t1 = 0;
            HRESULT thr, dhr;
            { tt::AppCall app; thr = s->GetTime(&t0, &t1); dhr = s->IsDiscontinuity(); }
            if (thr == S_OK) out_s->SetTime(&t0, &t1);
            else if (thr == (HRESULT)0x00040270) out_s->SetTime(&t0, nullptr);
            else out_s->SetTime(nullptr, nullptr);
            out_s->SetDiscontinuity(dhr == S_OK ? TRUE : FALSE);
            out_s->SetPreroll(FALSE);
            out_s->SetSyncPoint(TRUE);
            hr = op->deliver(out_s);
            out_s->Release();
            return hr;
        }
        if (clsid_ == CLSID_ACMWrapper && !outs_.empty() && outs_[0]->connected_locked()) {
            if (!tt_probe_com_slots(s, { 3, 5, 11, 15 })) return E_POINTER;
            GenericOutPin *op = outs_[0];
            if (in_ && in_->mt_.pbFormat && in_->mt_.cbFormat >= 16 && op->mt_.pbFormat && op->mt_.cbFormat >= 16) {
                BYTE *src_p = nullptr;
                LONG src_len;
                { tt::AppCall app; src_len = s->GetActualDataLength(); }
                if (src_len <= 0) return S_OK;
                HRESULT ghr;
                { tt::AppCall app; ghr = s->GetPointer(&src_p); }
                if (ghr < 0 || !src_p) return E_FAIL;
                REFERENCE_TIME t0 = 0, t1 = 0;
                HRESULT thr;
                bool disc;
                { tt::AppCall app; thr = s->GetTime(&t0, &t1); disc = (s->IsDiscontinuity() == S_OK); }
                DWORD src_off = 0;
                HRESULT last_hr = S_OK;
                while (src_off < (DWORD)src_len) {
                    IMediaSample_ *out_s = nullptr;
                    HRESULT hr = op->get_buffer(&out_s);
                    if (hr < 0 || !out_s) return hr < 0 ? hr : E_FAIL;
                    BYTE *dst_p = nullptr;
                    LONG dst_cap = out_s->GetSize();
                    if (dst_cap <= 0 || out_s->GetPointer(&dst_p) < 0 || !dst_p) {
                        out_s->Release();
                        return E_FAIL;
                    }
                    DWORD used = 0, made = 0;
                    bool ok_conv = false;
                    {
                        pthread_mutex_lock(&acm_mu_);
                        if (acm_open_locked(in_->mt_, op->mt_)) {
                            ACMSTREAMHEADER_DS hdr{};
                            hdr.cbStruct = sizeof(hdr);
                            hdr.pbSrc = src_p + src_off;
                            hdr.cbSrcLength = (DWORD)src_len - src_off;
                            hdr.pbDst = dst_p;
                            hdr.cbDstLength = (DWORD)dst_cap;
                            if (acm_prep_fn_(acm_has_, &hdr, 0) == 0) {
                                DWORD cflags = (!acm_started_ || (disc && src_off == 0)) ? 0x10u /* ACM_STREAMCONVERTF_START */ : 0u;
                                ok_conv = (acm_conv_fn_(acm_has_, &hdr, cflags) == 0);
                                if (ok_conv) acm_started_ = true;
                                used = hdr.cbSrcLengthUsed;
                                made = hdr.cbDstLengthUsed;
                                acm_unprep_fn_(acm_has_, &hdr, 0);
                            }
                        }
                        pthread_mutex_unlock(&acm_mu_);
                    }
                    if (!ok_conv) {
                        out_s->Release();
                        return E_FAIL;
                    }
                    if (made > 0) {
                        out_s->SetActualDataLength((LONG)made);
                        if (src_off == 0 && thr == S_OK) out_s->SetTime(&t0, &t1);
                        else if (src_off == 0 && thr == (HRESULT)0x00040270) out_s->SetTime(&t0, nullptr);
                        else out_s->SetTime(nullptr, nullptr);
                        out_s->SetMediaTime(nullptr, nullptr);
                        out_s->SetSyncPoint(TRUE);
                        out_s->SetPreroll(FALSE);
                        out_s->SetDiscontinuity(disc && src_off == 0 ? TRUE : FALSE);
                        last_hr = op->deliver(out_s);
                        out_s->Release();
                        if (last_hr != S_OK) return last_hr;
                    } else {
                        out_s->Release();
                    }
                    if (used == 0) break;
                    src_off += used;
                }
                return last_hr;
            }
        }
        if ((clsid_ == CLSID_CMpegAudioCodec || clsid_ == CLSID_MPEGLayer3Decoder) &&
            !outs_.empty() && outs_[0]->connected_locked()) {
#ifndef TT_HAVE_FFMPEG
            return E_FAIL;
#else
            if (!tt_probe_com_slots(s, { 3, 5, 11, 15 })) return E_POINTER;
            GenericOutPin *op = outs_[0];
            BYTE *src_p = nullptr;
            LONG src_len;
            { tt::AppCall app; src_len = s->GetActualDataLength(); }
            if (src_len <= 0) return S_OK;
            HRESULT ghr;
            { tt::AppCall app; ghr = s->GetPointer(&src_p); }
            if (ghr < 0 || !src_p) return E_FAIL;
            AVCodecID cid = (clsid_ == CLSID_MPEGLayer3Decoder) ? AV_CODEC_ID_MP3 : AV_CODEC_ID_MP2;
            if (clsid_ == CLSID_CMpegAudioCodec && in_ && in_->mt_.pbFormat && in_->mt_.cbFormat >= sizeof(MPEG1WAVEFORMAT_DS)) {
                MPEG1WAVEFORMAT_DS mwf{};
                memcpy(&mwf, in_->mt_.pbFormat, sizeof(mwf));
                if (mwf.fwHeadLayer == 1) cid = AV_CODEC_ID_MP1;
            }
            DWORD sample_rate = 44100;
            WORD out_ch = 2, out_bits = 16;
            if (op->mt_.pbFormat && op->mt_.cbFormat >= 16) {
                WAVEFORMATEX_DS owf{};
                memcpy(&owf, op->mt_.pbFormat, 16);
                if (owf.nSamplesPerSec > 0) sample_rate = owf.nSamplesPerSec;
                if (owf.nChannels > 0 && owf.nChannels <= 2) out_ch = owf.nChannels;
                if (owf.wBitsPerSample == 8 || owf.wBitsPerSample == 16) out_bits = owf.wBitsPerSample;
            }
            WORD blk = (WORD)(out_ch * (out_bits / 8));
            static constexpr LONG kMaxMpegSampleBytes = 64 * 1024 * 1024;
            if (src_len > kMaxMpegSampleBytes) return E_OUTOFMEMORY;
            tt_guest_need(src_p, (size_t)src_len);   /* a bad sample faults here, not under mpeg_mu_ */
            size_t in_alloc = (size_t)src_len + AV_INPUT_BUFFER_PADDING_SIZE;
            std::unique_ptr<uint8_t, decltype(&free)> in_buf((uint8_t *)malloc(in_alloc), &free);
            if (!in_buf) return E_OUTOFMEMORY;
            if (!tt_peek_copy(in_buf.get(), src_p, (size_t)src_len)) return E_POINTER;
            memset(in_buf.get() + (size_t)src_len, 0, AV_INPUT_BUFFER_PADDING_SIZE);
            src_p = in_buf.get();
            tt::TryBuf pcm_out;
            std::unique_ptr<uint8_t, decltype(&free)> pad_buf(nullptr, &free);
            size_t pad_cap = 0;
            HRESULT dec_hr = S_OK;
            {
                pthread_mutex_lock(&mpeg_mu_);
                if (!mpeg_open_locked(cid)) {
                    pthread_mutex_unlock(&mpeg_mu_);
                    return E_FAIL;
                }
                size_t pos = 0;
                while (pos < (size_t)src_len) {
                    size_t scan = pos;
                    while (scan + 4 <= (size_t)src_len && tt_mpeg_audio_frame_bytes(src_p + scan, (size_t)src_len - scan) == 0) scan++;
                    size_t flen = (scan + 4 <= (size_t)src_len) ? tt_mpeg_audio_frame_bytes(src_p + scan, (size_t)src_len - scan) : 0;
                    size_t chunk = (flen > 0 && flen <= (size_t)src_len - scan) ? flen : ((size_t)src_len - pos);
                    if (flen > 0 && flen <= (size_t)src_len - scan) pos = scan;
                    uint8_t *pkt_data = nullptr;
                    if (pos + chunk == (size_t)src_len) {
                        pkt_data = src_p + pos;
                    } else {
                        size_t need = chunk + AV_INPUT_BUFFER_PADDING_SIZE;
                        if (need > pad_cap) {
                            uint8_t *nb = (uint8_t *)realloc(pad_buf.get(), need);
                            if (!nb) { dec_hr = E_OUTOFMEMORY; break; }
                            pad_buf.release();
                            pad_buf.reset(nb);
                            pad_cap = need;
                        }
                        memcpy(pad_buf.get(), src_p + pos, chunk);
                        memset(pad_buf.get() + chunk, 0, AV_INPUT_BUFFER_PADDING_SIZE);
                        pkt_data = pad_buf.get();
                    }
                    mpeg_pkt_->data = pkt_data;
                    mpeg_pkt_->size = (int)chunk;
                    av.avcodec_send_packet(mpeg_ctx_, mpeg_pkt_);
                    while (av.avcodec_receive_frame(mpeg_ctx_, mpeg_frm_) >= 0) {
                        AVFrame *f = mpeg_frm_;
                        if (f->ch_layout.nb_channels <= 0 || f->nb_samples <= 0) continue;
                        unsigned fch = (unsigned)f->ch_layout.nb_channels, ns = (unsigned)f->nb_samples;
                        bool planar = f->format == AV_SAMPLE_FMT_FLTP || f->format == AV_SAMPLE_FMT_S16P || f->format == AV_SAMPLE_FMT_S32P;
                        size_t fbytes = (size_t)ns * blk;
                        std::unique_ptr<uint8_t, decltype(&free)> ftmp((uint8_t *)malloc(fbytes), &free);
                        if (!ftmp) { dec_hr = E_OUTOFMEMORY; break; }
                        uint8_t *dst = ftmp.get();
                        for (unsigned i = 0; i < ns; ++i) {
                            for (WORD k = 0; k < out_ch; ++k) {
                                unsigned sk = k < fch ? k : 0;
                                const uint8_t *sp = planar ? f->extended_data[sk] : f->extended_data[0];
                                size_t idx = planar ? i : (size_t)i * fch + sk;
                                int v = 0;
                                switch (f->format) {
                                case AV_SAMPLE_FMT_FLTP: case AV_SAMPLE_FMT_FLT: {
                                    float fv = ((const float *)sp)[idx] * 32768.0f;
                                    v = fv >= 32767.0f ? 32767 : fv <= -32768.0f ? -32768 : (int)lrintf(fv);
                                    break;
                                }
                                case AV_SAMPLE_FMT_S16P: case AV_SAMPLE_FMT_S16: v = ((const int16_t *)sp)[idx]; break;
                                case AV_SAMPLE_FMT_S32P: case AV_SAMPLE_FMT_S32: v = ((const int32_t *)sp)[idx] >> 16; break;
                                default: break;
                                }
                                if (v < -32768) v = -32768; else if (v > 32767) v = 32767;
                                if (out_bits == 8) *dst++ = (uint8_t)((v >> 8) + 128);
                                else { *dst++ = (uint8_t)v; *dst++ = (uint8_t)(v >> 8); }
                            }
                        }
                        if (!pcm_out.append(ftmp.get(), fbytes)) { dec_hr = E_OUTOFMEMORY; break; }
                    }
                    if (dec_hr < 0) break;
                    pos += chunk;
                }
                pthread_mutex_unlock(&mpeg_mu_);
            }
            if (dec_hr < 0) return dec_hr;
            if (pcm_out.size() == 0) return S_OK;
            REFERENCE_TIME t0 = 0, t1 = 0;
            HRESULT thr;
            bool disc;
            { tt::AppCall app; thr = s->GetTime(&t0, &t1); disc = (s->IsDiscontinuity() == S_OK); }
            REFERENCE_TIME cur_pts = (thr == S_OK || thr == (HRESULT)0x00040270) ? t0 : stream_pts_;
            size_t off = 0;
            HRESULT last_hr = S_OK;
            while (off < pcm_out.size()) {
                IMediaSample_ *out_s = nullptr;
                HRESULT hr = op->get_buffer(&out_s);
                if (hr < 0 || !out_s) return hr < 0 ? hr : E_FAIL;
                BYTE *dst_p = nullptr;
                LONG dst_cap = out_s->GetSize();
                if (dst_cap <= 0 || out_s->GetPointer(&dst_p) < 0 || !dst_p) {
                    out_s->Release();
                    return E_FAIL;
                }
                size_t chunk = pcm_out.size() - off;
                if (chunk > (size_t)dst_cap) chunk = ((size_t)dst_cap / blk) * blk;
                if (chunk == 0) { out_s->Release(); return E_FAIL; }
                memcpy(dst_p, pcm_out.data() + off, chunk);
                out_s->SetActualDataLength((LONG)chunk);
                uint64_t cframes = chunk / blk;
                REFERENCE_TIME start = cur_pts;
                REFERENCE_TIME stop = start + (REFERENCE_TIME)(cframes * 10000000ull / sample_rate);
                cur_pts = stop;
                stream_pts_ = stop;
                out_s->SetTime(&start, &stop);
                out_s->SetMediaTime(nullptr, nullptr);
                out_s->SetSyncPoint(TRUE);
                out_s->SetPreroll(FALSE);
                out_s->SetDiscontinuity(disc && off == 0 ? TRUE : FALSE);
                last_hr = op->deliver(out_s);
                out_s->Release();
                if (last_hr != S_OK) return last_hr;
                off += chunk;
            }
            return last_hr;
#endif
        }
        if (clsid_ == CLSID_CMpegVideoCodec && !outs_.empty() && outs_[0]->connected_locked()) {
#ifndef TT_HAVE_FFMPEG
            return E_FAIL;
#else
            if (!tt_probe_com_slots(s, { 3, 5, 11, 15 })) return E_POINTER;
            GenericOutPin *op = outs_[0];
            BYTE *src_p = nullptr;
            LONG src_len;
            { tt::AppCall app; src_len = s->GetActualDataLength(); }
            if (src_len <= 0) return S_OK;
            HRESULT ghr;
            { tt::AppCall app; ghr = s->GetPointer(&src_p); }
            if (ghr < 0 || !src_p) return E_FAIL;
            static constexpr LONG kMaxMpegSampleBytes = 64 * 1024 * 1024;
            if (src_len > kMaxMpegSampleBytes) return E_OUTOFMEMORY;
            tt_guest_need(src_p, (size_t)src_len);   /* a bad sample faults here, not under mpeg_mu_ */
            size_t in_alloc = (size_t)src_len + AV_INPUT_BUFFER_PADDING_SIZE;
            std::unique_ptr<uint8_t, decltype(&free)> in_buf((uint8_t *)malloc(in_alloc), &free);
            if (!in_buf) return E_OUTOFMEMORY;
            if (!tt_peek_copy(in_buf.get(), src_p, (size_t)src_len)) return E_POINTER;
            memset(in_buf.get() + (size_t)src_len, 0, AV_INPUT_BUFFER_PADDING_SIZE);
            bool is_seq_end = (src_len == 4 && in_buf.get()[0] == 0x00 && in_buf.get()[1] == 0x00 && in_buf.get()[2] == 0x01 && in_buf.get()[3] == 0xb7);
            std::vector<MpegBuf> frames;
            {
                pthread_mutex_lock(&mpeg_mu_);
                if (!mpeg_open_locked(AV_CODEC_ID_MPEG1VIDEO)) {
                    pthread_mutex_unlock(&mpeg_mu_);
                    return E_FAIL;
                }
                if (is_seq_end) {
                    av.avcodec_send_packet(mpeg_ctx_, nullptr);
                } else {
                    mpeg_pkt_->data = in_buf.get();
                    mpeg_pkt_->size = (int)src_len;
                    av.avcodec_send_packet(mpeg_ctx_, mpeg_pkt_);
                }
                size_t queued_bytes = 0;
                while (av.avcodec_receive_frame(mpeg_ctx_, mpeg_frm_) >= 0) {
                    if (frames.size() >= 64u || queued_bytes >= 64u * 1024u * 1024u) continue;
                    MpegBuf img;
                    if (mpeg_convert_video_locked(mpeg_frm_, op->mt_, &img)) {
                        queued_bytes += img.n;
                        frames.push_back(std::move(img));
                    }
                }
                if (is_seq_end) av.avcodec_flush_buffers(mpeg_ctx_);
                pthread_mutex_unlock(&mpeg_mu_);
            }
            REFERENCE_TIME t0 = 0, t1 = 0;
            HRESULT thr;
            bool disc;
            { tt::AppCall app; thr = s->GetTime(&t0, &t1); disc = (s->IsDiscontinuity() == S_OK); }
            bool has_ts = (thr == S_OK || thr == (HRESULT)0x00040270);
            HRESULT last_hr = S_OK;
            for (size_t fi = 0; fi < frames.size(); ++fi) {
                IMediaSample_ *out_s = nullptr;
                HRESULT hr = op->get_buffer(&out_s);
                if (hr < 0 || !out_s) return hr < 0 ? hr : E_FAIL;
                AM_MEDIA_TYPE *dyn = nullptr;
                LONG dyn_len = 0;
                if (out_s->GetMediaType(&dyn) == S_OK && dyn) {
                    const BITMAPINFOHEADER_ *db = ds::mt_bih(dyn);
                    dyn_len = dyn->lSampleSize > 0 ? (LONG)dyn->lSampleSize
                            : (db && db->biSizeImage > 0 ? (LONG)db->biSizeImage : out_s->GetSize());
                    ds::mt_delete(dyn);
                }
                BYTE *dst_p = nullptr;
                LONG dst_cap = out_s->GetSize();
                LONG out_len = dyn_len > 0 ? dyn_len : (op->mt_.lSampleSize > 0 ? (LONG)op->mt_.lSampleSize : dst_cap);
                if (out_len > dst_cap) out_len = dst_cap;
                if (out_len > 0 && out_s->GetPointer(&dst_p) >= 0 && dst_p) {
                    size_t cp = frames[fi].n < (size_t)out_len ? frames[fi].n : (size_t)out_len;
                    if (cp) memcpy(dst_p, frames[fi].p, cp);
                    if (cp < (size_t)out_len) memset(dst_p + cp, 0, (size_t)out_len - cp);
                }
                out_s->SetActualDataLength(out_len > 0 ? out_len : 0);
                REFERENCE_TIME start = (fi == 0 && has_ts) ? t0 : stream_pts_;
                REFERENCE_TIME stop = start;
                stream_pts_ = start + 400000;
                out_s->SetTime(&start, &stop);
                out_s->SetSyncPoint(TRUE);
                out_s->SetDiscontinuity(disc && fi == 0 ? TRUE : FALSE);
                last_hr = op->deliver(out_s);
                out_s->Release();
                if (last_hr != S_OK) return last_hr;
            }
            return last_hr;
#endif
        }
        HRESULT hr = S_OK;
        for (auto *op : outs_) {
            if (op->connected_locked()) hr = op->deliver(s);
        }
        return hr;
    }
    HRESULT end_of_stream(ds::InputPin *) override
    {
        if (state_ == State_Stopped) return S_OK;
        if (flushing_) return (clsid_ == CLSID_SmartTee) ? S_OK : S_FALSE;
#ifdef TT_HAVE_FFMPEG
        if (clsid_ == CLSID_CMpegVideoCodec && !outs_.empty() && outs_[0]->connected_locked()) {
            GenericOutPin *op = outs_[0];
            bool draining = false;
            {
                pthread_mutex_lock(&mpeg_mu_);
                if (mpeg_ctx_) {
                    av.avcodec_send_packet(mpeg_ctx_, nullptr);
                    draining = true;
                }
                pthread_mutex_unlock(&mpeg_mu_);
            }
            for (int drained = 0; draining && drained < 256; ++drained) {
                MpegBuf img;
                bool have_frame = false, converted = false;
                {
                    pthread_mutex_lock(&mpeg_mu_);
                    if (mpeg_ctx_ && !flushing_ && state_ != State_Stopped) {
                        if (av.avcodec_receive_frame(mpeg_ctx_, mpeg_frm_) >= 0) {
                            have_frame = true;
                            converted = mpeg_convert_video_locked(mpeg_frm_, op->mt_, &img);
                        }
                    }
                    pthread_mutex_unlock(&mpeg_mu_);
                }
                if (!have_frame) break;
                if (!converted) continue;
                IMediaSample_ *out_s = nullptr;
                if (op->get_buffer(&out_s) < 0 || !out_s) break;
                tt::CallRefs orefs;
                orefs.hold(out_s, [](void *x) { tt::com_release_safe(static_cast<IMediaSample_ *>(x)); });
                BYTE *dst_p = nullptr;
                LONG dst_cap = out_s->GetSize();
                LONG out_len = op->mt_.lSampleSize > 0 ? (LONG)op->mt_.lSampleSize : dst_cap;
                if (out_len > dst_cap) out_len = dst_cap;
                if (out_len > 0 && out_s->GetPointer(&dst_p) >= 0 && dst_p) {
                    size_t cp = img.n < (size_t)out_len ? img.n : (size_t)out_len;
                    if (cp) memcpy(dst_p, img.p, cp);
                    if (cp < (size_t)out_len) memset(dst_p + cp, 0, (size_t)out_len - cp);
                }
                out_s->SetActualDataLength(out_len > 0 ? out_len : 0);
                REFERENCE_TIME start = stream_pts_, stop = start;
                stream_pts_ = start + 400000;
                out_s->SetTime(&start, &stop);
                out_s->SetSyncPoint(TRUE);
                out_s->SetDiscontinuity(FALSE);
                op->deliver(out_s);
            }
            if (draining) {
                pthread_mutex_lock(&mpeg_mu_);
                if (mpeg_ctx_) av.avcodec_flush_buffers(mpeg_ctx_);
                pthread_mutex_unlock(&mpeg_mu_);
            }
        }
#endif
        for (auto *op : outs_) if (op->connected_locked()) op->deliver_eos();
        return S_OK;
    }
    HRESULT begin_flush(ds::InputPin *) override
    {
        flushing_ = true;
        for (auto *op : outs_) if (op->connected_locked()) op->deliver_begin_flush();
        return S_OK;
    }
    HRESULT end_flush(ds::InputPin *) override
    {
        flushing_ = false;
        need_keyframe_ = false;
        stream_pts_ = 0;
        {
            pthread_mutex_lock(&acm_mu_);
            if (acm_has_ && acm_reset_fn_) acm_reset_fn_(acm_has_, 0);
            acm_started_ = false;
            pthread_mutex_unlock(&acm_mu_);
        }
        mpeg_flush();
        for (auto *op : outs_) if (op->connected_locked()) op->deliver_end_flush();
        return S_OK;
    }
    HRESULT new_segment(ds::InputPin *, REFERENCE_TIME a, REFERENCE_TIME b, double r) override
    {
        for (auto *op : outs_) if (op->connected_locked()) op->deliver_new_segment(a, b, r);
        return S_OK;
    }
};

HRESULT WINAPI ColorConvInAlloc::GetBuffer(IMediaSample_ **s, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{
    HRESULT hr = inner_->GetBuffer(s, a, b, f);
    if (hr < 0) return hr;
    if (!state_) return hr;
    std::shared_ptr<IMemAllocator_> op_alloc;
    IMediaSample_ *old_pending = nullptr;
    AM_MEDIA_TYPE *old_mt = nullptr;
    {
        tt::ScopedLock l(state_->mu);
        if (!state_->active || !state_->out_alloc) return hr;
        old_pending = state_->pending; state_->pending = nullptr;
        old_mt = state_->dyn_mt; state_->dyn_mt = nullptr;
        op_alloc = state_->out_alloc;
    }
    /* Release stale pending sample BEFORE GetBuffer so a 1-buffer downstream allocator cannot deadlock. */
    if (old_pending) old_pending->Release();
    if (old_mt) ds::mt_delete(old_mt);
    IMediaSample_ *out_s = nullptr;
    if (op_alloc->GetBuffer(&out_s, a, b, f | 4 /* AM_GBF_NOWAIT */) >= 0 && out_s) {
        AM_MEDIA_TYPE *dyn = nullptr;
        if (out_s->GetMediaType(&dyn) == S_OK && dyn) {
            if (colorconv_validate_mt(dyn) != S_OK) {
                ds::mt_delete(dyn);
                dyn = nullptr;
            }
        }
        IMediaSample_ *drop_s = nullptr;
        AM_MEDIA_TYPE *drop_mt = nullptr;
        {
            tt::ScopedLock l(state_->mu);
            if (state_->active && state_->out_alloc) {
                drop_s = state_->pending; state_->pending = out_s;
                drop_mt = state_->dyn_mt; state_->dyn_mt = dyn;
            } else {
                drop_s = out_s;
                drop_mt = dyn;
            }
        }
        if (drop_s) drop_s->Release();
        if (drop_mt) ds::mt_delete(drop_mt);
    }
    return hr;
}
void GenericOutPin::sync_color_out_alloc()
{
    auto *tf = static_cast<TransformFilter *>(filter_);
    DsRefPtr<ColorConvState> st;
    std::shared_ptr<IMemAllocator_> a;
    {
        tt::ScopedLock l(tf->lock_);
        st = tf->color_state_;
        a = rec_alloc_ref_;
    }
    if (st) st->set_out_alloc(std::move(a));
}
HRESULT GenericInPin::receive_can_block()
{
    std::shared_ptr<IMemInputPin_> inp;
    {
        tt::ScopedLock l(filter_->lock_);
        for (size_t i = 0; ; ++i) {
            ds::BasePin *p = filter_->pin(i);
            if (!p) break;
            if (p->dir_ == PINDIR_OUTPUT) {
                auto *op = static_cast<GenericOutPin *>(p);
                if (op->rec_input_ref_) { inp = op->rec_input_ref_; break; }
            }
        }
    }
    if (!inp) return S_OK;
    return inp->ReceiveCanBlock();
}
HRESULT GenericInPin::on_connect(IPin_ *)
{
    if (in_fmt_kind_ == 2) {
        auto *tf = static_cast<TransformFilter *>(filter_);
        tf->detach_color_alloc();
        IMemAllocator_ *base = nullptr;
        if (ds::create_mem_allocator(&base) >= 0 && base) {
            DsRefPtr<ColorConvState> st(new (std::nothrow) ColorConvState());
            if (st) {
                std::shared_ptr<IMemAllocator_> out_a;
                {
                    tt::ScopedLock l(tf->lock_);
                    if (!tf->outs_.empty() && tf->outs_[0] && tf->outs_[0]->connected())
                        out_a = tf->outs_[0]->rec_alloc_ref_;
                    st->active = true;
                    st->out_alloc = std::move(out_a);
                    tf->color_state_ = st;
                }
                auto *proxy = new (std::nothrow) ColorConvInAlloc(base, std::move(st));
                if (proxy) {
                    notify_allocator(proxy, FALSE);
                    proxy->Release();
                } else {
                    tf->detach_color_alloc();
                    base->Release();
                }
            } else {
                base->Release();
            }
        }
    }
    return S_OK;
}
void GenericOutPin::close_codecs()
{
    if (fmt_kind_ == 9 || fmt_kind_ == 10 || fmt_kind_ == 11)
        static_cast<TransformFilter *>(filter_)->mpeg_close();
    else if (filter_->clsid_ == CLSID_ACMWrapper)
        static_cast<TransformFilter *>(filter_)->acm_close();
}
void GenericInPin::on_disconnect()
{
    if (in_fmt_kind_ == 1) static_cast<TransformFilter *>(filter_)->vfw_close();
    if (in_fmt_kind_ == 2) {
        auto *tf = static_cast<TransformFilter *>(filter_);
        tf->detach_color_alloc();
    }
    if (in_fmt_kind_ == 3 || in_fmt_kind_ == 5 || in_fmt_kind_ == 6)
        static_cast<TransformFilter *>(filter_)->mpeg_close();
    else if (filter_->clsid_ == CLSID_ACMWrapper)
        static_cast<TransformFilter *>(filter_)->acm_close();
}

/* ================================================================== Pull-mode Splitters (WAVEParser, AviSplitter, MPEG1Splitter) */

static const GUID kTIME_FORMAT_SAMPLE          = { 0x7b785572, 0x8c82, 0x11cf, { 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6 } };
static const GUID kMEDIASUBTYPE_MPEG1VideoCD   = { 0xe436eb85, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIASUBTYPE_MPEG1Video     = { 0xe436eb86, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIASUBTYPE_MPEG1Audio     = { 0xe436eb87, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIASUBTYPE_mp3            = { 0x00000055, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

struct __attribute__((packed)) MPEGLAYER3WAVEFORMAT_DS {
    WAVEFORMATEX_DS wfx;
    WORD wID;
    DWORD fdwFlags;
    WORD nBlockSize;
    WORD nFramesPerBlock;
    WORD nCodecDelay;
};
static_assert(sizeof(MPEGLAYER3WAVEFORMAT_DS) == 30, "MPEGLAYER3WAVEFORMAT_DS layout");

struct MPEG1VIDEOINFO_HDR_DS {
    VIDEOINFOHEADER_ hdr;
    DWORD dwStartTimeCode;
    DWORD cbSequenceHeader;
    BYTE bSequenceHeader[1];
};

static bool parse_mpeg1_audio_hdr(const BYTE *d, size_t n, MPEG1WAVEFORMAT_DS *mwf, MPEGLAYER3WAVEFORMAT_DS *mp3, bool *is_l3, DWORD *bitrate_out)
{
    for (size_t i = 0; i + 4 <= n; ++i) {
        tt_mpeg_audio_hdr hdr;
        if (!tt_mpeg_audio_parse_hdr(d + i, n - i, &hdr)) continue;
        WORD fsz = (WORD)hdr.frame_bytes;
        memset(mwf, 0, sizeof(*mwf));
        mwf->wfx.wFormatTag = 0x0050;
        mwf->wfx.nChannels = hdr.channels;
        mwf->wfx.nSamplesPerSec = hdr.sample_rate;
        mwf->wfx.nAvgBytesPerSec = hdr.bitrate / 8u;
        mwf->wfx.nBlockAlign = fsz ? fsz : 1;
        mwf->wfx.wBitsPerSample = 0;
        mwf->wfx.cbSize = sizeof(*mwf) - sizeof(WAVEFORMATEX_DS);
        mwf->fwHeadLayer = (WORD)(hdr.layer == 3 ? 1 : hdr.layer == 2 ? 2 : 4);
        mwf->dwHeadBitrate = hdr.bitrate;
        mwf->fwHeadMode = (WORD)(1u << hdr.mode);
        mwf->fwHeadModeExt = (WORD)(1u << hdr.mode_ext);
        mwf->wHeadEmphasis = (WORD)(hdr.emphasis + 1);
        mwf->fwHeadFlags = (WORD)((hdr.private_bit ? 1 : 0) | (hdr.copyright ? 2 : 0) | (hdr.original ? 4 : 0) |
                                  (hdr.protection ? 8 : 0) | (hdr.version == 3 ? 0x10 : 0));
        *is_l3 = (hdr.layer == 1);
        if (mp3) {
            memset(mp3, 0, sizeof(*mp3));
            mp3->wfx.wFormatTag = 0x0055;
            mp3->wfx.nChannels = hdr.channels;
            mp3->wfx.nSamplesPerSec = hdr.sample_rate;
            mp3->wfx.nAvgBytesPerSec = hdr.bitrate / 8u;
            mp3->wfx.nBlockAlign = 1;
            mp3->wfx.wBitsPerSample = 0;
            mp3->wfx.cbSize = sizeof(*mp3) - sizeof(WAVEFORMATEX_DS);
            mp3->wID = 1;
            mp3->fdwFlags = 0;
            mp3->nBlockSize = fsz ? fsz : 1;
            mp3->nFramesPerBlock = 1;
            mp3->nCodecDelay = 0;
        }
        if (bitrate_out) *bitrate_out = hdr.bitrate;
        return true;
    }
    return false;
}

class PullSplitterFilter;
class PullSplitterOutPin;

class PullSplitSeeking final : public IMediaSeeking_ {
public:
    PullSplitterOutPin *pin_;
    explicit PullSplitSeeking(PullSplitterOutPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCapabilities(DWORD *c) override;
    HRESULT WINAPI CheckCapabilities(DWORD *c) override;
    HRESULT WINAPI IsFormatSupported(const GUID *f) override;
    HRESULT WINAPI QueryPreferredFormat(GUID *f) override;
    HRESULT WINAPI GetTimeFormat(GUID *f) override;
    HRESULT WINAPI IsUsingTimeFormat(const GUID *f) override;
    HRESULT WINAPI SetTimeFormat(const GUID *f) override;
    HRESULT WINAPI GetDuration(LONGLONG *d) override;
    HRESULT WINAPI GetStopPosition(LONGLONG *s) override;
    HRESULT WINAPI GetCurrentPosition(LONGLONG *c) override;
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf) override;
    HRESULT WINAPI SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf) override;
    HRESULT WINAPI GetPositions(LONGLONG *cur, LONGLONG *stop) override;
    HRESULT WINAPI GetAvailable(LONGLONG *e, LONGLONG *l) override;
    HRESULT WINAPI SetRate(double r) override;
    HRESULT WINAPI GetRate(double *r) override;
    HRESULT WINAPI GetPreroll(LONGLONG *p) override;
};

class PullSplitterOutPin final : public ds::OutputPin {
public:
    struct Packet {
        std::vector<BYTE> data;
        REFERENCE_TIME start = 0;
        REFERENCE_TIME stop = 0;
        bool has_time = false;
        bool sync = true;
    };
    PullSplitterFilter *sf_;
    std::vector<AM_MEDIA_TYPE> types_;
    std::vector<Packet> packets_;
    bool is_video_ = false;
    BYTE stream_id_ = 0;
    DWORD sample_rate_ = 0;
    DWORD block_align_ = 1;
    DWORD dw_scale_ = 0;
    DWORD dw_rate_ = 0;
    DWORD dw_length_ = 0;
    LONGLONG duration_100ns_ = 0;
    LONGLONG cur_pos_100ns_ = 0;
    LONGLONG stop_pos_100ns_ = 0;
    double rate_ = 1.0;
    GUID time_fmt_ = TIME_FORMAT_MEDIA_TIME;
    PullSplitSeeking seek_{ this };
    ds::PassThruPosition pos_;
    /* Latched dynamic downstream RGB format (e.g. DirectDrawMediaStream's direct-surface allocator). */
    bool has_dyn_fmt_ = false;
    bool dst_top_down_ = false;
    LONG dst_w_ = 0, dst_h_ = 0;
    uint64_t dst_stride_ = 0;
    RECT dst_rc_{};

    void reset_dyn_fmt()
    {
        has_dyn_fmt_ = false;
        dst_top_down_ = false;
        dst_w_ = dst_h_ = 0;
        dst_stride_ = 0;
        dst_rc_ = {};
    }
    HRESULT on_connect(IPin_ *peer) override { reset_dyn_fmt(); return ds::OutputPin::on_connect(peer); }
    void on_disconnect() override { reset_dyn_fmt(); ds::OutputPin::on_disconnect(); }

    PullSplitterOutPin(PullSplitterFilter *sf, const WCHAR *name);
    ~PullSplitterOutPin() override
    {
        for (auto &m : types_) ds::mt_free(&m);
        release_out_pin_conn(alloc_, input_);
    }
    void add_type(const AM_MEDIA_TYPE &mt)
    {
        AM_MEDIA_TYPE cp{};
        ds::mt_copy(&cp, &mt);
        types_.push_back(cp);
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        for (const auto &t : types_) {
            if (mt->majortype == t.majortype && mt->subtype == t.subtype &&
                mt->formattype == t.formattype && mt->cbFormat == t.cbFormat &&
                (!mt->cbFormat || (mt->pbFormat && t.pbFormat &&
                                   tt_mem_readable(mt->pbFormat, mt->cbFormat) &&
                                   memcmp(mt->pbFormat, t.pbFormat, mt->cbFormat) == 0)))
                return S_OK;
        }
        return S_FALSE;
    }
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        if (i < 0 || (size_t)i >= types_.size()) return VFW_S_NO_MORE_ITEMS;
        return ds::mt_copy(mt, &types_[(size_t)i]);
    }
    void buffer_props(ALLOCATOR_PROPERTIES *p) override
    {
        LONG max_sz = 65536;
        for (const auto &pkt : packets_)
            if ((LONG)pkt.data.size() > max_sz) max_sz = (LONG)pkt.data.size();
        p->cBuffers = 4;
        p->cbBuffer = max_sz;
        p->cbAlign = 1;
        p->cbPrefix = 0;
    }
    HRESULT query_extra(const GUID &iid, void **out) override;
};

class PullSplitterInPin final : public ds::InputPin {
public:
    PullSplitterFilter *sf_;
    PullSplitterInPin(PullSplitterFilter *sf, const WCHAR *name);
    bool uses_memory() override;
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override;
    HRESULT on_connect(IPin_ *peer) override;
    void on_disconnect() override;
};

class PullSplitterFilter final : public SafeBaseFilter {
public:
    enum Kind { SPLIT_WAVE, SPLIT_AVI, SPLIT_MPEG1 };
    struct StreamSelectTearOff final : public IAMStreamSelect_ {
        PullSplitterFilter *owner_;
        explicit StreamSelectTearOff(PullSplitterFilter *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Count(DWORD *streams) override
        {
            if (!streams || !tt_mem_writable(streams, sizeof(*streams))) return E_POINTER;
            DWORD n;
            { tt::ScopedLock l(owner_->lock_); n = (DWORD)owner_->outs_.size(); }
            return tt_poke(streams, n) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI Info(LONG index, AM_MEDIA_TYPE **media_type, DWORD *flags, LCID *lcid,
                            DWORD *group, WCHAR **name, tt::IUnknown **object, tt::IUnknown **unknown) override
        {
            if (media_type) { if (!tt_mem_writable(media_type, sizeof(*media_type))) return E_POINTER; *media_type = nullptr; }
            if (flags) { if (!tt_mem_writable(flags, sizeof(*flags))) return E_POINTER; *flags = 0; }
            if (lcid) { if (!tt_mem_writable(lcid, sizeof(*lcid))) return E_POINTER; *lcid = 0; }
            if (group) { if (!tt_mem_writable(group, sizeof(*group))) return E_POINTER; *group = 0; }
            if (name) { if (!tt_mem_writable(name, sizeof(*name))) return E_POINTER; *name = nullptr; }
            if (object) { if (!tt_mem_writable(object, sizeof(*object))) return E_POINTER; *object = nullptr; }
            if (unknown) { if (!tt_mem_writable(unknown, sizeof(*unknown))) return E_POINTER; *unknown = nullptr; }
            PullSplitterOutPin *pin = nullptr;
            {
                tt::ScopedLock l(owner_->lock_);
                if (index < 0 || (size_t)index >= owner_->outs_.size()) return S_FALSE;
                pin = owner_->outs_[(size_t)index];
            }
            if (media_type) {
                AM_MEDIA_TYPE mt{};
                if (pin->ConnectionMediaType(&mt) >= 0 || pin->get_type(0, &mt) == S_OK) {
                    *media_type = ds::mt_dup(&mt);
                    ds::mt_free(&mt);
                    if (!*media_type) return E_OUTOFMEMORY;
                }
            }
            if (flags) *flags = 1;
            if (lcid) *lcid = 0;
            if (group) *group = pin->is_video_ ? 0u : 1u;
            if (name) {
                WCHAR buf[24];
                static const char hex[] = "0123456789ABCDEF";
                static const char pfx[] = "Stream(";
                int j = 0;
                for (; pfx[j]; ++j) buf[j] = (WCHAR)pfx[j];
                BYTE sid = pin->stream_id_ ? pin->stream_id_ : (pin->is_video_ ? 0xE0 : 0xC0);
                buf[j++] = (WCHAR)hex[(sid >> 4) & 0xF];
                buf[j++] = (WCHAR)hex[sid & 0xF];
                buf[j++] = ')';
                buf[j] = 0;
                *name = ds::co_wcsdup(buf);
            }
            if (object) {
                pin->QueryInterface(IID_IUnknown, (void **)object);
            }
            return S_OK;
        }
        HRESULT WINAPI Enable(LONG index, DWORD) override
        {
            tt::ScopedLock l(owner_->lock_);
            if (index < 0 || (size_t)index >= owner_->outs_.size()) return E_INVALIDARG;
            return S_OK;
        }
    };

    Kind kind_;
    PullSplitterInPin *in_;
    std::vector<PullSplitterOutPin *> outs_, dead_;
    StreamSelectTearOff sel_{ this };
    HANDLE worker_ = nullptr;
    bool stop_worker_ = false;
    bool stopping_ = false;   /* on_stop() joining with lock_ dropped: seeks must not respawn worker_ */

    PullSplitterFilter(const GUID &clsid, Kind k)
        : SafeBaseFilter(clsid), kind_(k),
          in_(new (std::nothrow) PullSplitterInPin(this, k == SPLIT_MPEG1 ? DSW("Input") : DSW("input pin")))
    {
        if (in_) pins_.push_back(in_);
    }
    ~PullSplitterFilter() override
    {
        stop_streaming();
        for (auto *p : dead_) delete p;
    }
    void destroy() override { stop_streaming(); }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (kind_ == SPLIT_MPEG1 && iid == IID_IAMStreamSelect_) {
            AddRef();
            *out = static_cast<IAMStreamSelect_ *>(&sel_);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }

    void remove_outputs()
    {
        for (auto *o : outs_) {
            IPin_ *peer = nullptr;
            if (o->ConnectedTo(&peer) >= 0 && peer) {
                peer->Disconnect();
                o->Disconnect();
                peer->Release();
            }
            dead_.push_back(o);
        }
        outs_.clear();
        pins_.clear();
        pins_.push_back(in_);
    }

    void publish_outputs()
    {
        pins_.clear();
        if (kind_ == SPLIT_MPEG1) {
            pins_.push_back(in_);
            for (auto *o : outs_) pins_.push_back(o);
        } else {
            /* Windows WAVE Parser and AVI Splitter enumerate output pins BEFORE the input pin. */
            for (auto *o : outs_) pins_.push_back(o);
            pins_.push_back(in_);
        }
    }

    HRESULT parse_wave(const std::vector<BYTE> &buf)
    {
        if (buf.size() < 12 || memcmp(buf.data(), "RIFF", 4) != 0 || memcmp(buf.data() + 8, "WAVE", 4) != 0)
            return VFW_E_TYPE_NOT_ACCEPTED;
        AM_MEDIA_TYPE mt{};
        if (!parse_wave_header_mt(buf, &mt)) return VFW_E_TYPE_NOT_ACCEPTED;
        size_t data_off = 0, data_sz = 0;
        size_t off = 12;
        while (off + 8 <= buf.size()) {
            DWORD csz = 0;
            memcpy(&csz, buf.data() + off + 4, 4);
            size_t doff = off + 8;
            if (memcmp(buf.data() + off, "data", 4) == 0) {
                data_off = doff;
                data_sz = csz <= buf.size() - doff ? csz : buf.size() - doff;
                break;
            }
            if (csz > buf.size() - doff) break;
            size_t step = (size_t)csz + (csz & 1u);
            if (step > buf.size() - doff) break;
            off = doff + step;
        }
        auto *op = new (std::nothrow) PullSplitterOutPin(this, DSW("output"));
        if (!op) { ds::mt_free(&mt); return E_OUTOFMEMORY; }
        op->add_type(mt);
        const auto *wf = (const WAVEFORMATEX_DS *)mt.pbFormat;
        op->sample_rate_ = wf->nSamplesPerSec ? wf->nSamplesPerSec : 44100;
        op->block_align_ = wf->nBlockAlign ? wf->nBlockAlign : 1;
        DWORD abps = wf->nAvgBytesPerSec ? wf->nAvgBytesPerSec : (op->sample_rate_ * op->block_align_);
        op->duration_100ns_ = abps ? (LONGLONG)((uint64_t)data_sz * 10000000ull / (uint64_t)abps) : 0;
        op->stop_pos_100ns_ = op->duration_100ns_;
        if (data_sz > 0) {
            PullSplitterOutPin::Packet pkt;
            pkt.data.assign(buf.begin() + (ptrdiff_t)data_off, buf.begin() + (ptrdiff_t)(data_off + data_sz));
            pkt.start = 0;
            pkt.stop = op->duration_100ns_;
            pkt.has_time = true;
            op->packets_.push_back(std::move(pkt));
        }
        ds::mt_free(&mt);
        outs_.push_back(op);
        publish_outputs();
        return S_OK;
    }

    HRESULT parse_avi(const std::vector<BYTE> &buf)
    {
        if (buf.size() < 12 || memcmp(buf.data(), "RIFF", 4) != 0 || memcmp(buf.data() + 8, "AVI ", 4) != 0)
            return VFW_E_TYPE_NOT_ACCEPTED;
        struct StreamInfo {
            bool is_vid = false, is_aud = false;
            DWORD fcc = 0, scale = 0, rate = 0, length = 0;
            std::vector<BYTE> strf;
        };
        std::vector<StreamInfo> streams;
        size_t movi_off = 0, movi_end = 0;
        auto scan = [&](auto &&self, size_t pos, size_t end, int depth) -> void {
            if (depth > 4) return;
            while (pos + 8 <= end) {
                DWORD csz = 0;
                memcpy(&csz, buf.data() + pos + 4, 4);
                size_t data = pos + 8;
                if (csz > end - data) break;
                if (memcmp(buf.data() + pos, "LIST", 4) == 0 && csz >= 4) {
                    if (memcmp(buf.data() + data, "strl", 4) == 0) {
                        streams.emplace_back();
                        self(self, data + 4, data + csz, depth + 1);
                    } else if (memcmp(buf.data() + data, "movi", 4) == 0) {
                        movi_off = data + 4;
                        movi_end = data + csz;
                    } else {
                        self(self, data + 4, data + csz, depth + 1);
                    }
                } else if (memcmp(buf.data() + pos, "strh", 4) == 0 && csz >= 36 && !streams.empty()) {
                    auto &s = streams.back();
                    s.is_vid = (memcmp(buf.data() + data, "vids", 4) == 0);
                    s.is_aud = (memcmp(buf.data() + data, "auds", 4) == 0);
                    memcpy(&s.fcc, buf.data() + data + 4, 4);
                    memcpy(&s.scale, buf.data() + data + 20, 4);
                    memcpy(&s.rate, buf.data() + data + 24, 4);
                    memcpy(&s.length, buf.data() + data + 32, 4);
                } else if (memcmp(buf.data() + pos, "strf", 4) == 0 && !streams.empty()) {
                    streams.back().strf.assign(buf.data() + data, buf.data() + data + csz);
                }
                size_t step = (size_t)csz + (csz & 1u);
                if (step > end - data) break;
                pos = data + step;
            }
        };
        scan(scan, 12, buf.size(), 0);
        if (streams.empty()) return VFW_E_TYPE_NOT_ACCEPTED;
        std::vector<int> pin_of(streams.size(), -1);   /* AVI stream number -> outs_ index (skipped streams: -1) */
        for (size_t idx = 0; idx < streams.size(); ++idx) {
            const auto &s = streams[idx];
            if (!s.is_vid && !s.is_aud) continue;
            WCHAR nm[16];
            static const char pfx[] = "Stream ";
            int j = 0;
            for (; pfx[j]; ++j) nm[j] = (WCHAR)pfx[j];
            nm[j++] = (WCHAR)('0' + (idx / 10) % 10);
            nm[j++] = (WCHAR)('0' + idx % 10);
            nm[j] = 0;
            auto *op = new (std::nothrow) PullSplitterOutPin(this, nm);
            if (!op) { for (auto *p : outs_) delete p; outs_.clear(); return E_OUTOFMEMORY; }
            op->is_video_ = s.is_vid;
            op->dw_scale_ = s.scale;
            op->dw_rate_ = s.rate;
            op->dw_length_ = s.length;
            if (s.rate > 0)
                op->duration_100ns_ = (LONGLONG)((uint64_t)s.length * (uint64_t)s.scale * 10000000ull / (uint64_t)s.rate);
            op->stop_pos_100ns_ = op->duration_100ns_;
            AM_MEDIA_TYPE mt{};
            if (s.is_vid && s.strf.size() >= sizeof(BITMAPINFOHEADER_)) {
                DWORD cb = (DWORD)sizeof(VIDEOINFOHEADER_) + (DWORD)(s.strf.size() - sizeof(BITMAPINFOHEADER_));
                if (cb > 4096) cb = (DWORD)sizeof(VIDEOINFOHEADER_);
                BYTE *pb = (BYTE *)co_zalloc(cb);
                if (!pb) { delete op; for (auto *p : outs_) delete p; outs_.clear(); return E_OUTOFMEMORY; }
                auto *vih = (VIDEOINFOHEADER_ *)pb;
                memcpy(&vih->bmiHeader, s.strf.data(), cb - offsetof(VIDEOINFOHEADER_, bmiHeader));
                if (s.rate > 0) vih->AvgTimePerFrame = (REFERENCE_TIME)((uint64_t)s.scale * 10000000ull / (uint64_t)s.rate);
                DWORD fcc = vih->bmiHeader.biCompression ? vih->bmiHeader.biCompression : s.fcc;
                mt.majortype = MEDIATYPE_Video;
                mt.bFixedSizeSamples = FALSE;
                mt.bTemporalCompression = FALSE;
                mt.lSampleSize = 1;
                mt.formattype = FORMAT_VideoInfo;
                mt.cbFormat = cb;
                mt.pbFormat = pb;
                if (!fcc && vih->bmiHeader.biBitCount == 32) {
                    mt.subtype = MEDIASUBTYPE_ARGB32_;
                    op->add_type(mt);
                    mt.subtype = MEDIASUBTYPE_RGB32;
                    op->add_type(mt);
                } else {
                    mt.subtype = fcc ? GUID{ fcc, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } } : MEDIASUBTYPE_RGB24;
                    op->add_type(mt);
                }
                ds::mt_free(&mt);
            } else if (s.is_aud && s.strf.size() >= 16) {
                DWORD cb = (DWORD)(s.strf.size() < sizeof(WAVEFORMATEX_DS) ? sizeof(WAVEFORMATEX_DS) : s.strf.size());
                if (cb > 4096) cb = (DWORD)sizeof(WAVEFORMATEX_DS);
                BYTE *pb = (BYTE *)co_zalloc(cb);
                if (!pb) { delete op; for (auto *p : outs_) delete p; outs_.clear(); return E_OUTOFMEMORY; }
                memcpy(pb, s.strf.data(), s.strf.size() < cb ? s.strf.size() : cb);
                auto *wf = (WAVEFORMATEX_DS *)pb;
                op->sample_rate_ = wf->nSamplesPerSec;
                op->block_align_ = wf->nBlockAlign ? wf->nBlockAlign : 1;
                mt.majortype = MEDIATYPE_Audio;
                mt.subtype = (wf->wFormatTag == 1) ? MEDIASUBTYPE_PCM : GUID{ wf->wFormatTag, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
                mt.bFixedSizeSamples = TRUE;
                mt.lSampleSize = 1;
                mt.formattype = kFORMAT_WaveFormatEx;
                mt.cbFormat = cb;
                mt.pbFormat = pb;
                op->add_type(mt);
                ds::mt_free(&mt);
            }
            pin_of[idx] = (int)outs_.size();
            outs_.push_back(op);
        }
        if (outs_.empty()) return VFW_E_TYPE_NOT_ACCEPTED;
        if (movi_off && movi_end > movi_off) {
            std::vector<uint64_t> fidx(outs_.size(), 0);
            size_t pos = movi_off;
            while (pos + 8 <= movi_end) {
                DWORD csz = 0;
                memcpy(&csz, buf.data() + pos + 4, 4);
                size_t data = pos + 8;
                if (csz > movi_end - data) break;
                if (buf[pos] >= '0' && buf[pos] <= '9' && buf[pos + 1] >= '0' && buf[pos + 1] <= '9') {
                    size_t sid = (size_t)((buf[pos] - '0') * 10 + (buf[pos + 1] - '0'));
                    /* chunk ids count every strl, outs_ only the A/V ones (bug: a text stream shifted audio onto it) */
                    if (sid < pin_of.size() && pin_of[sid] >= 0) {
                        sid = (size_t)pin_of[sid];
                        auto *op = outs_[sid];
                        PullSplitterOutPin::Packet pkt;
                        pkt.data.assign(buf.data() + data, buf.data() + data + csz);
                        if (op->dw_rate_ > 0) {
                            pkt.start = (REFERENCE_TIME)(fidx[sid] * op->dw_scale_ * 10000000ull / op->dw_rate_);
                            pkt.stop = (REFERENCE_TIME)((fidx[sid] + 1) * op->dw_scale_ * 10000000ull / op->dw_rate_);
                            pkt.has_time = true;
                        }
                        fidx[sid]++;
                        op->packets_.push_back(std::move(pkt));
                    }
                }
                size_t step = (size_t)csz + (csz & 1u);
                if (step > movi_end - data) break;
                pos = data + step;
            }
        }
        publish_outputs();
        return S_OK;
    }

    HRESULT parse_mpeg1(const std::vector<BYTE> &buf)
    {
        if (buf.size() < 4) return VFW_E_TYPE_NOT_ACCEPTED;
        std::vector<BYTE> vid_bytes, aud_bytes;
        LONGLONG first_v_pts = -1, last_v_pts = -1, first_a_pts = -1, last_a_pts = -1;
        BYTE vid_sid = 0xE0, aud_sid = 0xC0;
        bool is_sys = false;
        for (size_t i = 0; i + 4 <= buf.size() && i < 64; ++i) {
            if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1 && buf[i + 3] == 0xBA) { is_sys = true; break; }
        }
        if (is_sys) {
            size_t pos = 0;
            while (pos + 4 <= buf.size()) {
                if (buf[pos] != 0 || buf[pos + 1] != 0 || buf[pos + 2] != 1) { ++pos; continue; }
                BYTE code = buf[pos + 3];
                if (code == 0xBA) { /* Pack header: 12 bytes for MPEG-1 */
                    pos += (pos + 4 < buf.size() && (buf[pos + 4] & 0xC0) == 0x40) ? 14 : 12;
                    continue;
                }
                if (code == 0xB9) break; /* Program end */
                if (pos + 6 > buf.size()) break;
                WORD plen = (WORD)((buf[pos + 4] << 8) | buf[pos + 5]);
                size_t pstart = pos + 6;
                size_t pend = pstart + plen <= buf.size() ? pstart + plen : buf.size();
                if ((code >= 0xC0 && code <= 0xDF) || (code >= 0xE0 && code <= 0xEF)) {
                    size_t p = pstart;
                    while (p < pend && buf[p] == 0xFF) ++p;
                    if (p + 2 <= pend && (buf[p] & 0xC0) == 0x40) p += 2;
                    LONGLONG pts = -1;
                    if (p < pend) {
                        BYTE b = buf[p];
                        if ((b & 0xF0) == 0x20 && p + 5 <= pend) {
                            uint64_t v = (((uint64_t)(buf[p] & 0x0E)) << 29) | ((uint64_t)buf[p + 1] << 22) |
                                         (((uint64_t)(buf[p + 2] & 0xFE)) << 14) | ((uint64_t)buf[p + 3] << 7) | (buf[p + 4] >> 1);
                            pts = (LONGLONG)(v * 10000000ull / 90000ull);
                            p += 5;
                        } else if ((b & 0xF0) == 0x30 && p + 10 <= pend) {
                            uint64_t v = (((uint64_t)(buf[p] & 0x0E)) << 29) | ((uint64_t)buf[p + 1] << 22) |
                                         (((uint64_t)(buf[p + 2] & 0xFE)) << 14) | ((uint64_t)buf[p + 3] << 7) | (buf[p + 4] >> 1);
                            pts = (LONGLONG)(v * 10000000ull / 90000ull);
                            p += 10;
                        } else if (b == 0x0F) {
                            p += 1;
                        }
                    }
                    if (p < pend) {
                        if (code >= 0xE0) {
                            vid_sid = code;
                            if (pts >= 0) { if (first_v_pts < 0) first_v_pts = pts; last_v_pts = pts; }
                            vid_bytes.insert(vid_bytes.end(), buf.begin() + (ptrdiff_t)p, buf.begin() + (ptrdiff_t)pend);
                        } else {
                            aud_sid = code;
                            if (pts >= 0) { if (first_a_pts < 0) first_a_pts = pts; last_a_pts = pts; }
                            aud_bytes.insert(aud_bytes.end(), buf.begin() + (ptrdiff_t)p, buf.begin() + (ptrdiff_t)pend);
                        }
                    }
                }
                pos = pend;
            }
        } else {
            MPEG1WAVEFORMAT_DS mwf{};
            bool is_l3 = false;
            DWORD br = 0;
            if (parse_mpeg1_audio_hdr(buf.data(), buf.size(), &mwf, nullptr, &is_l3, &br))
                aud_bytes = buf;
            else
                vid_bytes = buf;
        }
        LONGLONG base_pts = -1;
        if (first_v_pts >= 0) base_pts = first_v_pts;
        if (first_a_pts >= 0 && (base_pts < 0 || first_a_pts < base_pts)) base_pts = first_a_pts;
        LONGLONG max_pts = last_v_pts > last_a_pts ? last_v_pts : last_a_pts;
        LONGLONG sys_dur = (base_pts >= 0 && max_pts > base_pts) ? (max_pts - base_pts + 400000) : 0;

        if (!vid_bytes.empty()) {
            size_t seq_off = SIZE_MAX, gop_off = SIZE_MAX;
            for (size_t i = 0; i + 12 <= vid_bytes.size(); ++i) {
                if (vid_bytes[i] == 0 && vid_bytes[i + 1] == 0 && vid_bytes[i + 2] == 1) {
                    if (vid_bytes[i + 3] == 0xB3 && seq_off == SIZE_MAX) seq_off = i;
                    if (vid_bytes[i + 3] == 0xB8 && gop_off == SIZE_MAX) gop_off = i;
                }
            }
            if (seq_off != SIZE_MAX) {
                DWORD seq_len = 12;
                const BYTE *sh = vid_bytes.data() + seq_off;
                if (seq_off + 12 <= vid_bytes.size()) {
                    bool intra_q = (sh[11] & 2) != 0;
                    if (intra_q && seq_off + 12 + 64 <= vid_bytes.size()) seq_len += 64;
                    bool non_intra_q = (vid_bytes[seq_off + seq_len - 1] & 1) != 0;
                    if (non_intra_q && seq_off + seq_len + 64 <= vid_bytes.size()) seq_len += 64;
                }
                LONG w = ((LONG)sh[4] << 4) | (sh[5] >> 4);
                LONG h = (((LONG)sh[5] & 0xF) << 8) | sh[6];
                static const REFERENCE_TIME fr_tbl[16] = { 0, 417083, 416667, 400000, 333667, 333333, 200000, 166833, 166667, 0,0,0,0,0,0,0 };
                REFERENCE_TIME avg = fr_tbl[sh[7] & 0xF];
                DWORD tc = 0;
                if (gop_off != SIZE_MAX && gop_off + 8 <= vid_bytes.size()) {
                    const BYTE *g = vid_bytes.data() + gop_off + 4;
                    tc = ((DWORD)g[0] << 17) | ((DWORD)g[1] << 9) | ((DWORD)g[2] << 1) | (g[3] >> 7);
                }
                DWORD cb = (DWORD)offsetof(MPEG1VIDEOINFO_HDR_DS, bSequenceHeader[0]) + seq_len;
                BYTE *pb = (BYTE *)co_zalloc(cb);
                if (!pb) return E_OUTOFMEMORY;
                auto *vi = (MPEG1VIDEOINFO_HDR_DS *)pb;
                vi->hdr.rcSource = { 0, 0, w, h };
                vi->hdr.AvgTimePerFrame = avg;
                vi->hdr.bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
                vi->hdr.bmiHeader.biWidth = w;
                vi->hdr.bmiHeader.biHeight = h;
                vi->dwStartTimeCode = tc;
                vi->cbSequenceHeader = seq_len;
                memcpy(vi->bSequenceHeader, sh, seq_len);
                AM_MEDIA_TYPE mt{};
                mt.majortype = MEDIATYPE_Video;
                mt.subtype = MEDIASUBTYPE_MPEG1Payload_;
                mt.bFixedSizeSamples = FALSE;
                mt.bTemporalCompression = TRUE;
                mt.lSampleSize = 0;
                mt.formattype = FORMAT_MPEGVideo;
                mt.cbFormat = cb;
                mt.pbFormat = pb;
                auto *op = new (std::nothrow) PullSplitterOutPin(this, DSW("Video"));
                if (!op) { ds::mt_free(&mt); return E_OUTOFMEMORY; }
                op->is_video_ = true;
                op->stream_id_ = vid_sid;
                op->duration_100ns_ = sys_dur ? sys_dur : 10000000;
                op->stop_pos_100ns_ = op->duration_100ns_;
                op->add_type(mt);
                ds::mt_free(&mt);
                PullSplitterOutPin::Packet pkt;
                pkt.data = std::move(vid_bytes);
                pkt.start = (first_v_pts >= 0 && base_pts >= 0) ? (first_v_pts - base_pts) : 0;
                pkt.stop = op->duration_100ns_;
                pkt.has_time = true;
                op->packets_.push_back(std::move(pkt));
                outs_.push_back(op);
            }
        }
        if (!aud_bytes.empty()) {
            MPEG1WAVEFORMAT_DS mwf{};
            MPEGLAYER3WAVEFORMAT_DS mp3{};
            bool is_l3 = false;
            DWORD br = 0;
            if (parse_mpeg1_audio_hdr(aud_bytes.data(), aud_bytes.size(), &mwf, &mp3, &is_l3, &br)) {
                auto *op = new (std::nothrow) PullSplitterOutPin(this, DSW("Audio"));
                if (!op) { for (auto *p : outs_) delete p; outs_.clear(); return E_OUTOFMEMORY; }
                op->is_video_ = false;
                op->stream_id_ = aud_sid;
                op->sample_rate_ = mwf.wfx.nSamplesPerSec;
                op->block_align_ = mwf.wfx.nBlockAlign;
                LONGLONG adur = br ? (LONGLONG)((uint64_t)aud_bytes.size() * 80000000ull / (uint64_t)br) : 0;
                op->duration_100ns_ = sys_dur ? sys_dur : adur;
                op->stop_pos_100ns_ = op->duration_100ns_;
                AM_MEDIA_TYPE mt{};
                mt.majortype = MEDIATYPE_Audio;
                mt.subtype = MEDIASUBTYPE_MPEG1AudioPayload;
                mt.bFixedSizeSamples = TRUE;
                mt.bTemporalCompression = FALSE;
                mt.lSampleSize = 1;
                mt.formattype = kFORMAT_WaveFormatEx;
                mt.cbFormat = sizeof(mwf);
                mt.pbFormat = (BYTE *)&mwf;
                op->add_type(mt);
                mt.subtype = MEDIASUBTYPE_MPEG1Payload_;
                op->add_type(mt);
                if (is_l3) {
                    mt.subtype = kMEDIASUBTYPE_mp3;
                    mt.cbFormat = sizeof(mp3);
                    mt.pbFormat = (BYTE *)&mp3;
                    op->add_type(mt);
                }
                PullSplitterOutPin::Packet pkt;
                pkt.data = std::move(aud_bytes);
                pkt.start = (first_a_pts >= 0 && base_pts >= 0) ? (first_a_pts - base_pts) : 0;
                pkt.stop = op->duration_100ns_;
                pkt.has_time = true;
                op->packets_.push_back(std::move(pkt));
                outs_.push_back(op);
            }
        }
        if (outs_.empty()) return VFW_E_TYPE_NOT_ACCEPTED;
        publish_outputs();
        return S_OK;
    }

    HRESULT open_reader(IPin_ *peer)
    {
        if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
        IAsyncReader_ *rdr = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = peer->QueryInterface(IID_IAsyncReader, (void **)&rdr); }
        if (qhr < 0 || !rdr) return E_NOINTERFACE;
        if (!tt_probe_com_slots(rdr, { 7, 8 })) { tt::com_release_safe(rdr); return E_NOINTERFACE; }
        LONGLONG total = 0, avail = 0;
        HRESULT hr;
        { tt::AppCall app; hr = rdr->Length(&total, &avail); }
        if (hr < 0 || total <= 0) { tt::com_release_safe(rdr); return VFW_E_TYPE_NOT_ACCEPTED; }
        size_t want = (size_t)(total > 16 * 1024 * 1024 ? 16 * 1024 * 1024 : total);
        std::vector<BYTE> buf(want, 0);
        { tt::AppCall app; hr = rdr->SyncRead(0, (LONG)want, buf.data()); }
        tt::com_release_safe(rdr);
        if (hr < 0) return VFW_E_TYPE_NOT_ACCEPTED;
        if (kind_ == SPLIT_WAVE) return parse_wave(buf);
        if (kind_ == SPLIT_AVI) return parse_avi(buf);
        return parse_mpeg1(buf);
    }

    static void stream_proc(void *arg)
    {
        auto *self = (PullSplitterFilter *)arg;
        std::vector<PullSplitterOutPin *> act;
        {
            tt::ScopedLock l(self->lock_);
            for (auto *op : self->outs_) if (op->connected()) act.push_back(op);
        }
        for (auto *op : act)
            op->deliver_new_segment(op->cur_pos_100ns_, op->stop_pos_100ns_, op->rate_);
        for (auto *op : act) {
            LONG src_w = 0, src_h = 0, src_bpp = 0;
            bool src_top_down = false, has_rgb_src = false;
            uint64_t src_stride = 0;
            if (op->is_video_) {
                const BITMAPINFOHEADER_ *bih = ds::mt_bih(&op->mt_);
                if (bih && bih->biCompression == 0 /* BI_RGB */ &&
                    bih->biWidth > 0 && bih->biHeight != 0 && bih->biHeight != INT32_MIN &&
                    (bih->biBitCount == 8 || bih->biBitCount == 16 || bih->biBitCount == 24 || bih->biBitCount == 32) &&
                    tt_dib_stride((uint64_t)bih->biWidth, (uint32_t)bih->biBitCount, &src_stride) && src_stride > 0) {
                    src_w = bih->biWidth;
                    src_top_down = bih->biHeight < 0;
                    src_h = src_top_down ? -bih->biHeight : bih->biHeight;
                    src_bpp = bih->biBitCount;
                    has_rgb_src = true;
                }
            }
            for (const auto &pkt : op->packets_) {
                if (__atomic_load_n(&self->stop_worker_, __ATOMIC_ACQUIRE)) break;
                IMediaSample_ *s = nullptr;
                if (op->get_buffer(&s) < 0 || !s) break;
                tt::CallRefs srefs;
                srefs.hold(s, [](void *x) { tt::com_release_safe(static_cast<IMediaSample_ *>(x)); });
                if (!tt_probe_com_slots(s, { 3, 4, 6, 8, 12, 13 })) break;
                /* Downstream allocators (e.g. DirectDrawMediaStream's direct-surface allocator) attach
                 * a top-down / pitched VIDEOINFO via GetMediaType on the first sample of a surface. */
                if (has_rgb_src) {
                    AM_MEDIA_TYPE *dmt = nullptr;
                    HRESULT ghr = S_FALSE;
                    { tt::AppCall ac; ghr = s->GetMediaType(&dmt); }
                    if (ghr == S_OK && dmt && tt_mem_readable(dmt, sizeof(*dmt))) {
                        srefs.hold(dmt, [](void *x) { if (tt_mem_writable(x, sizeof(AM_MEDIA_TYPE))) ds::mt_delete(static_cast<AM_MEDIA_TYPE *>(x)); });
                        const BITMAPINFOHEADER_ *dbih = ds::mt_bih(dmt);
                        uint64_t dstride = 0;
                        if (dmt->majortype == MEDIATYPE_Video && dmt->subtype == op->mt_.subtype &&
                            dbih && dbih->biCompression == 0 /* BI_RGB */ &&
                            dbih->biWidth > 0 && dbih->biHeight != 0 && dbih->biHeight != INT32_MIN &&
                            dbih->biBitCount == src_bpp &&
                            tt_dib_stride((uint64_t)dbih->biWidth, (uint32_t)dbih->biBitCount, &dstride) && dstride > 0) {
                            LONG dw = dbih->biWidth;
                            LONG dh = dbih->biHeight < 0 ? -dbih->biHeight : dbih->biHeight;
                            op->dst_top_down_ = dbih->biHeight < 0;
                            op->dst_w_ = dw;
                            op->dst_h_ = dh;
                            op->dst_stride_ = dstride;
                            op->dst_rc_ = { 0, 0, dw, dh };
                            if (dmt->formattype == FORMAT_VideoInfo && dmt->pbFormat &&
                                dmt->cbFormat >= sizeof(VIDEOINFOHEADER_) &&
                                tt_mem_readable(dmt->pbFormat, sizeof(VIDEOINFOHEADER_))) {
                                const auto *dvih = (const VIDEOINFOHEADER_ *)dmt->pbFormat;
                                if (dvih->rcTarget.left >= 0 && dvih->rcTarget.top >= 0 &&
                                    dvih->rcTarget.right > dvih->rcTarget.left &&
                                    dvih->rcTarget.bottom > dvih->rcTarget.top &&
                                    dvih->rcTarget.right <= dw && dvih->rcTarget.bottom <= dh) {
                                    op->dst_rc_ = dvih->rcTarget;
                                }
                            }
                            op->has_dyn_fmt_ = true;
                        }
                        srefs.undo(dmt);
                    }
                }
                BYTE *dst = nullptr;
                LONG cap = 0;
                HRESULT phr = E_FAIL;
                { tt::AppCall ac; cap = s->GetSize(); phr = s->GetPointer(&dst); }
                LONG len = (LONG)pkt.data.size();
                if (len > cap) len = cap;
                if (has_rgb_src && op->has_dyn_fmt_ &&
                    (op->dst_top_down_ != src_top_down || op->dst_stride_ != src_stride ||
                     op->dst_h_ != src_h || op->dst_rc_.left > 0 || op->dst_rc_.top > 0 ||
                     op->dst_rc_.right < src_w || op->dst_rc_.bottom < src_h) &&
                    cap > 0 && phr >= 0 && dst && tt_mem_writable(dst, (size_t)cap)) {
                    LONG off_x = op->dst_rc_.left > 0 ? op->dst_rc_.left : 0;
                    LONG off_y = op->dst_rc_.top > 0 ? op->dst_rc_.top : 0;
                    LONG rc_w = (op->dst_rc_.right > off_x) ? (op->dst_rc_.right - off_x) : op->dst_w_;
                    LONG rc_h = (op->dst_rc_.bottom > off_y) ? (op->dst_rc_.bottom - off_y) : op->dst_h_;
                    LONG avail_w = op->dst_w_ > off_x ? (op->dst_w_ - off_x) : 0;
                    LONG avail_h = op->dst_h_ > off_y ? (op->dst_h_ - off_y) : 0;
                    LONG copy_w = src_w < rc_w ? src_w : rc_w;
                    if (copy_w > avail_w) copy_w = avail_w;
                    LONG copy_h = src_h < rc_h ? src_h : rc_h;
                    if (copy_h > avail_h) copy_h = avail_h;
                    uint64_t bpp_bytes = (uint64_t)(src_bpp / 8);
                    uint64_t row_bytes = (copy_w > 0) ? (uint64_t)copy_w * bpp_bytes : 0;
                    uint64_t dst_x_off = (uint64_t)off_x * bpp_bytes;
                    if (row_bytes > 0 && row_bytes <= src_stride &&
                        dst_x_off <= op->dst_stride_ && row_bytes <= op->dst_stride_ - dst_x_off) {
                        for (LONG y = 0; y < copy_h; ++y) {
                            LONG sy = src_top_down ? y : (src_h - 1 - y);
                            LONG dy = op->dst_top_down_ ? (off_y + y) : (op->dst_h_ - 1 - (off_y + y));
                            uint64_t soff = (uint64_t)sy * src_stride;
                            uint64_t doff = (uint64_t)dy * op->dst_stride_ + dst_x_off;
                            if (soff <= pkt.data.size() && row_bytes <= pkt.data.size() - soff &&
                                doff <= (uint64_t)cap && row_bytes <= (uint64_t)cap - doff)
                                memcpy(dst + (size_t)doff, pkt.data.data() + (size_t)soff, (size_t)row_bytes);
                        }
                    }
                    { tt::AppCall ac; s->SetActualDataLength(cap); }
                } else {
                    if (len > 0 && phr >= 0 && dst && tt_mem_writable(dst, (size_t)len))
                        memcpy(dst, pkt.data.data(), (size_t)len);
                    { tt::AppCall ac; s->SetActualDataLength(len); }
                }
                {
                    tt::AppCall ac;
                    if (pkt.has_time) {
                        REFERENCE_TIME st = pkt.start, en = pkt.stop;
                        s->SetTime(&st, &en);
                    }
                    s->SetSyncPoint(pkt.sync ? TRUE : FALSE);
                }
                HRESULT hr = op->deliver(s);
                srefs.undo(s);
                if (hr != S_OK) break;
            }
            if (!__atomic_load_n(&self->stop_worker_, __ATOMIC_ACQUIRE)) op->deliver_eos();
        }
    }

    void stop_streaming()
    {
        HANDLE th = nullptr;
        {
            tt::ScopedLock l(lock_);
            __atomic_store_n(&stop_worker_, true, __ATOMIC_RELEASE);
            th = worker_;
            worker_ = nullptr;
        }
        if (th) ds::thread_join(th);
    }

    HRESULT on_pause() override
    {
        if (state_ == State_Stopped) {
            bool any_conn = false;
            for (auto *op : outs_) if (op->connected()) any_conn = true;
            if (any_conn && !worker_) {
                __atomic_store_n(&stop_worker_, false, __ATOMIC_RELEASE);
                worker_ = ds::thread_start(stream_proc, this);
            }
        }
        return S_OK;
    }
    static void stop_unwound(void *p)
    {
        if (!p) return;
        auto *sf = static_cast<PullSplitterFilter *>(p);
        tt_mutex_lock_plain(&sf->lock_);
        sf->stopping_ = false;
        sf->cond_broadcast_plain();
        tt_mutex_unlock_plain(&sf->lock_);
    }
    HRESULT WINAPI Stop() override
    {
        tt::UnwindUndo u(nullptr, stop_unwound, true);
        std::vector<PullSplitterOutPin *> pins;
        {
            tt::ScopedLock l(lock_);
            while (stopping_ && !tt_process_only_exiter()) cond_wait();   /* a concurrent Stop() owns the join */
            if (state_ == State_Stopped || tt_process_only_exiter()) return S_OK;
            stopping_ = true;
            u.held(this);
            __atomic_store_n(&stop_worker_, true, __ATOMIC_RELEASE);
            pins = outs_;
        }
        /* Decommit allocators and join worker outside lock_ (never manually unlock BaseFilter::Stop's UnwindLock). */
        for (auto *op : pins) {
            if (IMemAllocator_ *a = ds::weak_addref(&lock_, &op->alloc_, &op->alloc_)) {
                tt::CallRefs refs;
                refs.hold(a, [](void *p) { tt::com_release_safe((IMemAllocator_ *)p); });
                if (tt_probe_com_slots(a, { 6 })) { tt::AppCall app; a->Decommit(); }
            }
        }
        for (;;) {
            HANDLE th = nullptr;
            {
                tt::ScopedLock l(lock_);
                th = worker_;
                worker_ = nullptr;
                if (!th) {
                    state_ = State_Stopped;
                    stopping_ = false;
                    u.end();
                    cond_broadcast();
                    return S_OK;
                }
            }
            ds::thread_join(th);
        }
    }
};

PullSplitterInPin::PullSplitterInPin(PullSplitterFilter *sf, const WCHAR *name) : ds::InputPin(sf, name), sf_(sf) {}
bool PullSplitterInPin::uses_memory() { return sf_->kind_ == PullSplitterFilter::SPLIT_MPEG1; }
HRESULT PullSplitterInPin::check_type(const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
    if (mt->majortype != MEDIATYPE_Stream) return S_FALSE;
    if (sf_->kind_ == PullSplitterFilter::SPLIT_WAVE) return mt->subtype == MEDIASUBTYPE_WAVE ? S_OK : S_FALSE;
    if (sf_->kind_ == PullSplitterFilter::SPLIT_AVI) return mt->subtype == MEDIASUBTYPE_Avi ? S_OK : S_FALSE;
    bool ok_sub = (mt->subtype == MEDIASUBTYPE_MPEG1System || mt->subtype == kMEDIASUBTYPE_MPEG1VideoCD ||
                   mt->subtype == kMEDIASUBTYPE_MPEG1Video || mt->subtype == kMEDIASUBTYPE_MPEG1Audio);
    if (!ok_sub) return S_FALSE;
    if (mt->formattype != GUID_NULL_ && mt->formattype != kFORMAT_WaveFormatEx) return S_FALSE;
    return S_OK;
}
HRESULT PullSplitterInPin::get_type(int i, AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
    if (sf_->kind_ != PullSplitterFilter::SPLIT_MPEG1) return VFW_S_NO_MORE_ITEMS;
    static const GUID *kSubs[4] = { &MEDIASUBTYPE_MPEG1System, &kMEDIASUBTYPE_MPEG1VideoCD, &kMEDIASUBTYPE_MPEG1Video, &kMEDIASUBTYPE_MPEG1Audio };
    if (i < 0 || i >= 4) return VFW_S_NO_MORE_ITEMS;
    memset(mt, 0, sizeof(*mt));
    mt->majortype = MEDIATYPE_Stream;
    mt->subtype = *kSubs[i];
    mt->bFixedSizeSamples = TRUE;
    mt->bTemporalCompression = TRUE;
    mt->lSampleSize = 1;
    return S_OK;
}
HRESULT PullSplitterInPin::on_connect(IPin_ *peer) { return sf_->open_reader(peer); }
void PullSplitterInPin::on_disconnect() { sf_->remove_outputs(); }

PullSplitterOutPin::PullSplitterOutPin(PullSplitterFilter *sf, const WCHAR *name)
    : ds::OutputPin(sf, name), sf_(sf), pos_(this, &seek_) {}

HRESULT WINAPI PullSplitSeeking::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI PullSplitSeeking::AddRef() { return pin_->AddRef(); }
ULONG WINAPI PullSplitSeeking::Release() { return pin_->Release(); }
HRESULT WINAPI PullSplitSeeking::GetCapabilities(DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    DWORD caps = AM_SEEKING_CanSeekAbsolute | AM_SEEKING_CanSeekForwards | AM_SEEKING_CanSeekBackwards |
                 AM_SEEKING_CanGetStopPos | AM_SEEKING_CanGetDuration;
    if (pin_->sf_->kind_ == PullSplitterFilter::SPLIT_WAVE) caps |= AM_SEEKING_CanDoSegments;
    *c = caps;
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::CheckCapabilities(DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    DWORD want = *c, sup = 0;
    GetCapabilities(&sup);
    *c = want & sup;
    if (!want || !*c) return E_FAIL;
    return (*c == want) ? S_OK : S_FALSE;
}
HRESULT WINAPI PullSplitSeeking::IsFormatSupported(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER;
    if (*f == TIME_FORMAT_MEDIA_TIME) return S_OK;
    if (pin_->sf_->kind_ == PullSplitterFilter::SPLIT_WAVE && *f == kTIME_FORMAT_SAMPLE) return S_OK;
    if (pin_->sf_->kind_ == PullSplitterFilter::SPLIT_AVI && pin_->is_video_ && *f == TIME_FORMAT_FRAME) return S_OK;
    return S_FALSE;
}
HRESULT WINAPI PullSplitSeeking::QueryPreferredFormat(GUID *f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
    *f = TIME_FORMAT_MEDIA_TIME;
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::GetTimeFormat(GUID *f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
    *f = pin_->time_fmt_;
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::IsUsingTimeFormat(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER;
    return (*f == pin_->time_fmt_) ? S_OK : S_FALSE;
}
HRESULT WINAPI PullSplitSeeking::SetTimeFormat(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER;
    if (IsFormatSupported(f) != S_OK) return E_INVALIDARG;
    pin_->time_fmt_ = *f;
    return S_OK;
}
static HRESULT split_convert(PullSplitterOutPin *p, LONGLONG *t, const GUID &tf, LONGLONG src, const GUID &sf)
{
    if (tf == sf) { *t = src; return S_OK; }
    if (p->sf_->kind_ == PullSplitterFilter::SPLIT_WAVE && p->sample_rate_ > 0) {
        if (sf == kTIME_FORMAT_SAMPLE && tf == TIME_FORMAT_MEDIA_TIME) { *t = (LONGLONG)((double)src * 10000000.0 / (double)p->sample_rate_); return S_OK; }
        if (sf == TIME_FORMAT_MEDIA_TIME && tf == kTIME_FORMAT_SAMPLE) { *t = (LONGLONG)((double)src * (double)p->sample_rate_ / 10000000.0); return S_OK; }
    }
    if (p->sf_->kind_ == PullSplitterFilter::SPLIT_AVI && p->is_video_ && p->dw_scale_ > 0 && p->dw_rate_ > 0) {
        if ((sf == TIME_FORMAT_FRAME || sf == kTIME_FORMAT_SAMPLE) && tf == TIME_FORMAT_MEDIA_TIME) { *t = (LONGLONG)((double)src * (double)p->dw_scale_ * 10000000.0 / (double)p->dw_rate_); return S_OK; }
        if (sf == TIME_FORMAT_MEDIA_TIME && (tf == TIME_FORMAT_FRAME || tf == kTIME_FORMAT_SAMPLE)) { *t = (LONGLONG)((double)src * (double)p->dw_rate_ / ((double)p->dw_scale_ * 10000000.0)); return S_OK; }
    }
    return E_INVALIDARG;
}
HRESULT WINAPI PullSplitSeeking::ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    if ((tf && !tt_mem_readable(tf, sizeof(*tf))) || (sf && !tt_mem_readable(sf, sizeof(*sf)))) return E_POINTER;
    GUID dst_f = tf ? *tf : pin_->time_fmt_;
    GUID src_f = sf ? *sf : pin_->time_fmt_;
    if (dst_f == GUID_NULL_ || src_f == GUID_NULL_) return E_INVALIDARG;
    if (dst_f == src_f) { *t = src; return S_OK; }
    return split_convert(pin_, t, dst_f, src, src_f);
}
HRESULT WINAPI PullSplitSeeking::GetDuration(LONGLONG *d)
{
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
    return split_convert(pin_, d, pin_->time_fmt_, pin_->duration_100ns_, TIME_FORMAT_MEDIA_TIME);
}
HRESULT WINAPI PullSplitSeeking::GetStopPosition(LONGLONG *s)
{
    if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
    return split_convert(pin_, s, pin_->time_fmt_, pin_->stop_pos_100ns_, TIME_FORMAT_MEDIA_TIME);
}
HRESULT WINAPI PullSplitSeeking::GetCurrentPosition(LONGLONG *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    return split_convert(pin_, c, pin_->time_fmt_, pin_->cur_pos_100ns_, TIME_FORMAT_MEDIA_TIME);
}
HRESULT WINAPI PullSplitSeeking::SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf)
{
    DWORD cm = cf & AM_SEEKING_PositioningBitsMask;
    DWORD sm = sf & AM_SEEKING_PositioningBitsMask;
    auto bad = [](LONGLONG *p, DWORD m, DWORD f) {
        if (!p) return false;
        if ((f & AM_SEEKING_ReturnTime) && !tt_mem_writable(p, sizeof(*p))) return true;
        return m != AM_SEEKING_NoPositioning && !tt_mem_readable(p, sizeof(*p));
    };
    if (bad(cur, cm, cf) || bad(stop, sm, sf)) return E_POINTER;
    if (cm != AM_SEEKING_NoPositioning) {
        if (!cur) return E_POINTER;
        LONGLONG v = 0;
        if (split_convert(pin_, &v, TIME_FORMAT_MEDIA_TIME, *cur, pin_->time_fmt_) < 0) return E_INVALIDARG;
        if (cm == AM_SEEKING_AbsolutePositioning) pin_->cur_pos_100ns_ = v;
        else if (cm == AM_SEEKING_RelativePositioning) pin_->cur_pos_100ns_ += v;
    }
    if (sm != AM_SEEKING_NoPositioning) {
        if (!stop) return E_POINTER;
        LONGLONG v = 0;
        if (split_convert(pin_, &v, TIME_FORMAT_MEDIA_TIME, *stop, pin_->time_fmt_) < 0) return E_INVALIDARG;
        if (sm == AM_SEEKING_AbsolutePositioning) pin_->stop_pos_100ns_ = v;
        else if (sm == AM_SEEKING_RelativePositioning) pin_->stop_pos_100ns_ += v;
        else if (sm == AM_SEEKING_IncrementalPositioning) pin_->stop_pos_100ns_ = pin_->cur_pos_100ns_ + v;
    }
    if ((cf & AM_SEEKING_ReturnTime) && cur) GetCurrentPosition(cur);
    if ((sf & AM_SEEKING_ReturnTime) && stop) GetStopPosition(stop);
    if (cm != AM_SEEKING_NoPositioning) {
        std::vector<PullSplitterOutPin *> snap;
        bool active = false;
        {
            tt::ScopedLock l(pin_->sf_->lock_);
            active = (pin_->sf_->state_ != State_Stopped);
            if (active) {
                snap = pin_->sf_->outs_;
                pin_->sf_->inner_addref();
            }
        }
        if (active) {
            for (auto *o : snap) if (o->connected_locked()) o->deliver_begin_flush();
            pin_->sf_->stop_streaming();
            for (auto *o : snap) if (o->connected_locked()) o->deliver_end_flush();
            {
                tt::ScopedLock l(pin_->sf_->lock_);
                if (pin_->sf_->state_ != State_Stopped && !pin_->sf_->stopping_ && !pin_->sf_->worker_) {
                    __atomic_store_n(&pin_->sf_->stop_worker_, false, __ATOMIC_RELEASE);
                    pin_->sf_->worker_ = ds::thread_start(PullSplitterFilter::stream_proc, pin_->sf_);
                }
            }
            pin_->sf_->inner_release();
        }
    }
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::GetPositions(LONGLONG *cur, LONGLONG *stop)
{
    HRESULT hr = S_OK;
    if (cur) hr = GetCurrentPosition(cur);
    if (stop && hr >= 0) hr = GetStopPosition(stop);
    return hr;
}
HRESULT WINAPI PullSplitSeeking::GetAvailable(LONGLONG *e, LONGLONG *l)
{
    if (e && tt_mem_writable(e, sizeof(*e))) *e = 0;
    if (l && tt_mem_writable(l, sizeof(*l))) GetDuration(l);
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::SetRate(double r)
{
    if (r <= 0.0) return E_INVALIDARG;
    pin_->rate_ = r;
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::GetRate(double *r)
{
    if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
    *r = pin_->rate_;
    return S_OK;
}
HRESULT WINAPI PullSplitSeeking::GetPreroll(LONGLONG *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    return E_NOTIMPL;
}

HRESULT PullSplitterOutPin::query_extra(const GUID &iid, void **out)
{
    if (iid == IID_IMediaSeeking) { AddRef(); *out = static_cast<IMediaSeeking_ *>(&seek_); return S_OK; }
    if (iid == IID_IMediaPosition && sf_->kind_ != PullSplitterFilter::SPLIT_MPEG1) { AddRef(); *out = static_cast<IMediaPosition_ *>(&pos_); return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}

/* ================================================================== quartz: AllocPresenter */

struct VMRALLOCATIONINFO_ {
    DWORD dwFlags;
    BITMAPINFOHEADER_ *lpHdr;
    void *lpPixFmt;
    SIZE szAspectRatio;
    DWORD dwMinBuffers;
    DWORD dwMaxBuffers;
    DWORD dwInterlaceFlags;
    SIZE szNativeSize;
};
struct DDPF_VMR { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; };
struct DDSCAPS2_VMR { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; };
struct DDCOLORKEY_VMR { DWORD low, high; };
struct DDSD2_VMR {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount;
    DWORD dwMipMapCount;
    DWORD dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DDCOLORKEY_VMR ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    DDPF_VMR pf;
    DDSCAPS2_VMR caps;
    DWORD dwTextureStage;
};
static_assert(sizeof(DDSD2_VMR) == (TT_64 ? 136 : 124), "DDSURFACEDESC2 ABI size");
struct IDD7_VMR : tt::IUnknown {
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI CreateClipper(DWORD, void **, void *) = 0;
    virtual HRESULT WINAPI CreatePalette(DWORD, void *, void **, void *) = 0;
    virtual HRESULT WINAPI CreateSurface(DDSD2_VMR *, void **, void *) = 0;
    virtual HRESULT WINAPI DuplicateSurface(void *, void **) = 0;
    virtual HRESULT WINAPI EnumDisplayModes(DWORD, DDSD2_VMR *, void *, void *) = 0;
    virtual HRESULT WINAPI EnumSurfaces(DWORD, DDSD2_VMR *, void *, void *) = 0;
    virtual HRESULT WINAPI FlipToGDISurface() = 0;
    virtual HRESULT WINAPI GetCaps(void *, void *) = 0;
    virtual HRESULT WINAPI GetDisplayMode(DDSD2_VMR *) = 0;
    virtual HRESULT WINAPI GetFourCCCodes(DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI GetGDISurface(void **) = 0;
    virtual HRESULT WINAPI GetMonitorFrequency(DWORD *) = 0;
    virtual HRESULT WINAPI GetScanLine(DWORD *) = 0;
    virtual HRESULT WINAPI GetVerticalBlankStatus(BOOL *) = 0;
    virtual HRESULT WINAPI Initialize(GUID *) = 0;
    virtual HRESULT WINAPI RestoreDisplayMode() = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND, DWORD) = 0;
};
struct IDDSurf1_VMR : tt::IUnknown {
    virtual HRESULT WINAPI AddAttachedSurface(void *s) = 0;
};
struct IVMRWindowlessControl_ap : tt::IUnknown {
    virtual HRESULT WINAPI GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh) = 0;
    virtual HRESULT WINAPI GetMinIdealVideoSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetMaxIdealVideoSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI SetVideoPosition(const RECT *src, const RECT *dst) = 0;
    virtual HRESULT WINAPI GetVideoPosition(RECT *src, RECT *dst) = 0;
    virtual HRESULT WINAPI GetAspectRatioMode(DWORD *m) = 0;
    virtual HRESULT WINAPI SetAspectRatioMode(DWORD m) = 0;
    virtual HRESULT WINAPI SetVideoClippingWindow(HWND hwnd) = 0;
    virtual HRESULT WINAPI RepaintVideo(HWND hwnd, HDC hdc) = 0;
    virtual HRESULT WINAPI DisplayModeChanged() = 0;
    virtual HRESULT WINAPI GetCurrentImage(BYTE **dib) = 0;
    virtual HRESULT WINAPI SetBorderColor(DWORD c) = 0;
    virtual HRESULT WINAPI GetBorderColor(DWORD *c) = 0;
    virtual HRESULT WINAPI SetColorKey(DWORD c) = 0;
    virtual HRESULT WINAPI GetColorKey(DWORD *c) = 0;
};

class AllocPresenterImpl;
class AllocPresenterImage final : public IVMRImagePresenter_ {
public:
    AllocPresenterImpl *owner_;
    explicit AllocPresenterImage(AllocPresenterImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI StartPresenting(DWORD_PTR) override { return S_OK; }
    HRESULT WINAPI StopPresenting(DWORD_PTR) override { return S_OK; }
    HRESULT WINAPI PresentImage(DWORD_PTR, void *info) override { return info ? S_OK : E_POINTER; }
};
class AllocPresenterWindowless final : public IVMRWindowlessControl_ap {
public:
    AllocPresenterImpl *owner_;
    explicit AllocPresenterWindowless(AllocPresenterImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh) override;
    HRESULT WINAPI GetMinIdealVideoSize(LONG *w, LONG *h) override { return GetNativeVideoSize(w, h, nullptr, nullptr); }
    HRESULT WINAPI GetMaxIdealVideoSize(LONG *w, LONG *h) override { return GetNativeVideoSize(w, h, nullptr, nullptr); }
    HRESULT WINAPI SetVideoPosition(const RECT *src, const RECT *dst) override;
    HRESULT WINAPI GetVideoPosition(RECT *src, RECT *dst) override;
    HRESULT WINAPI GetAspectRatioMode(DWORD *m) override;
    HRESULT WINAPI SetAspectRatioMode(DWORD m) override;
    HRESULT WINAPI SetVideoClippingWindow(HWND h) override;
    HRESULT WINAPI RepaintVideo(HWND, HDC) override { return S_OK; }
    HRESULT WINAPI DisplayModeChanged() override { return S_OK; }
    HRESULT WINAPI GetCurrentImage(BYTE **dib) override;
    HRESULT WINAPI SetBorderColor(DWORD c) override;
    HRESULT WINAPI GetBorderColor(DWORD *c) override;
    HRESULT WINAPI SetColorKey(DWORD c) override;
    HRESULT WINAPI GetColorKey(DWORD *c) override;
};
class AllocPresenterImpl final : public tt::AggCom<AllocPresenterImpl, IVMRSurfaceAllocator_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<tt::IUnknown> notify_;
    std::shared_ptr<IDD7_VMR> ddraw_;
    std::shared_ptr<tt::IUnknown> surf_;
    SIZE native_size_{ 0, 0 };
    SIZE aspect_ratio_{ 0, 0 };
    RECT src_rect_{ 0, 0, 0, 0 };
    RECT dst_rect_{ 0, 0, 0, 0 };
    bool has_src_rect_ = false;
    bool has_dst_rect_ = false;
    DWORD ar_mode_ = 0;
    DWORD border_clr_ = 0;
    DWORD color_key_ = 0;
    HWND clip_hwnd_ = nullptr;
    AllocPresenterImage presenter_{ this };
    AllocPresenterWindowless windowless_{ this };

    ~AllocPresenterImpl()
    {
        surf_.reset();
        ddraw_.reset();
        notify_.reset();
        pthread_mutex_destroy(&lock_);
    }
    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IVMRSurfaceAllocator_) {
            AddRef();
            *out = static_cast<IVMRSurfaceAllocator_ *>(this);
            return S_OK;
        }
        if (g == IID_IVMRImagePresenter_) {
            AddRef();
            *out = static_cast<IVMRImagePresenter_ *>(&presenter_);
            return S_OK;
        }
        if (g == IID_IVMRWindowlessControl) {
            AddRef();
            *out = static_cast<IVMRWindowlessControl_ap *>(&windowless_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI AllocateSurface(DWORD_PTR, void *info_ptr, DWORD *actual, void **surf) override
    {
        if (!info_ptr || !actual || !surf || !tt_mem_readable(info_ptr, sizeof(VMRALLOCATIONINFO_)) ||
            !tt_mem_writable(actual, sizeof(*actual)) || !tt_mem_writable(surf, sizeof(*surf)))
            return E_POINTER;
        *actual = 0;
        *surf = nullptr;
        VMRALLOCATIONINFO_ info{};
        memcpy(&info, info_ptr, sizeof(info));
        if (!info.lpHdr || !tt_mem_readable(info.lpHdr, sizeof(BITMAPINFOHEADER_)))
            return E_POINTER;
        BITMAPINFOHEADER_ bih{};
        memcpy(&bih, info.lpHdr, sizeof(bih));
        if (bih.biSize < sizeof(BITMAPINFOHEADER_) || bih.biWidth <= 0 || bih.biHeight == 0 || bih.biHeight == INT32_MIN)
            return E_INVALIDARG;
        if (bih.biCompression == 0 /* BI_RGB */ || bih.biCompression == 3 /* BI_BITFIELDS */) {
            if (bih.biBitCount != 32) return E_FAIL;
            if (bih.biCompression == 3 && bih.biSize > sizeof(BITMAPINFOHEADER_))
                return (HRESULT)0x88760091 /* DDERR_INVALIDPIXELFORMAT */;
        }

        std::shared_ptr<IDD7_VMR> dd;
        pthread_mutex_lock(&lock_);
        dd = ddraw_;
        pthread_mutex_unlock(&lock_);

        if (!dd) {
            typedef HRESULT (WINAPI *ddce_t)(GUID *, void **, const GUID *, void *);
            tt_module *m = tt_load_library("ddraw.dll", nullptr);
            auto ddce = m ? (ddce_t)tt_get_proc_address(m, "DirectDrawCreateEx", 0) : nullptr;
            if (!ddce) return E_FAIL;
            IDD7_VMR *raw_dd = nullptr;
            HRESULT hr = ddce(nullptr, (void **)&raw_dd, &IID_IDirectDraw7_ds, nullptr);
            if (hr < 0 || !raw_dd) return hr < 0 ? hr : E_FAIL;
            std::shared_ptr<IDD7_VMR> created = make_com_shared(raw_dd, false);
            created->SetCooperativeLevel(nullptr, 0x00000008 /* DDSCL_NORMAL */);
            pthread_mutex_lock(&lock_);
            if (!ddraw_) ddraw_ = created;
            dd = ddraw_;
            pthread_mutex_unlock(&lock_);
        }

        DDSD2_VMR desc{};
        desc.dwSize = sizeof(desc);
        if (info.dwMaxBuffers > 64) return E_INVALIDARG;
        DWORD back = (info.dwMaxBuffers > 1) ? info.dwMaxBuffers : 0;
        desc.dwFlags = 0x1 /* DDSD_CAPS */ | 0x2 /* DDSD_HEIGHT */ | 0x4 /* DDSD_WIDTH */ | 0x1000 /* DDSD_PIXELFORMAT */;
        desc.caps.dwCaps = 0x40 /* DDSCAPS_OFFSCREENPLAIN */;
        desc.dwWidth = (DWORD)bih.biWidth;
        desc.dwHeight = (DWORD)(bih.biHeight < 0 ? -bih.biHeight : bih.biHeight);
        desc.pf.dwSize = sizeof(desc.pf);
        if (bih.biCompression != 0 && bih.biCompression != 3) {
            desc.pf.dwFlags = 0x4 /* DDPF_FOURCC */;
            desc.pf.dwFourCC = bih.biCompression;
        } else {
            desc.pf.dwFlags = 0x40 /* DDPF_RGB */;
            desc.pf.dwRGBBitCount = 32;
            desc.pf.dwRBitMask = 0x00ff0000;
            desc.pf.dwGBitMask = 0x0000ff00;
            desc.pf.dwBBitMask = 0x000000ff;
        }

        void *raw_surf = nullptr;
        HRESULT hr = E_FAIL;
        if (back) {
            /* Win11 AllocPresenter builds a manual flip chain of standalone offscreenplain surfaces (no DDSCAPS_COMPLEX, no DDSD_BACKBUFFERCOUNT). */
            static const GUID kIID_IDirectDraw1 = { 0x6C14DB80, 0xA733, 0x11CE, { 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60 } };
            static const GUID kIID_IDirectDrawSurface7 = { 0x06675a80, 0x3b9b, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
            IDD7_VMR *dd1 = nullptr;
            hr = dd->QueryInterface(kIID_IDirectDraw1, (void **)&dd1);
            if (hr >= 0 && dd1) {
                desc.dwSize = TT_64 ? 120u : 108u; /* sizeof(DDSURFACEDESC) */
                std::vector<IDDSurf1_VMR *> chain;
                chain.reserve(back + 1);
                for (DWORD i = 0; i <= back; ++i) {
                    desc.caps.dwCaps = 0x40u /* DDSCAPS_OFFSCREENPLAIN */ |
                                       (i == 0 ? 0x20u /* DDSCAPS_FRONTBUFFER */ : (i == 1 ? 0x4u /* DDSCAPS_BACKBUFFER */ : 0u));
                    void *s1 = nullptr;
                    hr = dd1->CreateSurface(&desc, &s1, nullptr);
                    if (hr < 0 || !s1) { if (hr >= 0) hr = E_FAIL; break; }
                    chain.push_back(static_cast<IDDSurf1_VMR *>(s1));
                    if (i > 0) {
                        hr = chain[i - 1]->AddAttachedSurface(chain[i]);
                        if (hr < 0) break;
                    }
                }
                if (hr >= 0 && !chain.empty())
                    hr = chain[0]->QueryInterface(kIID_IDirectDrawSurface7, &raw_surf);
                for (size_t i = chain.size(); i > 0; --i) chain[i - 1]->Release();
                dd1->Release();
            }
        } else {
            hr = dd->CreateSurface(&desc, &raw_surf, nullptr);
        }
        if (hr == (HRESULT)0x88760091 /* DDERR_INVALIDPIXELFORMAT */)
            return (HRESULT)0x80040273 /* VFW_E_DDRAW_CAPS_NOT_SUITABLE */;
        if (hr < 0 || !raw_surf) return hr < 0 ? hr : E_FAIL;

        std::shared_ptr<tt::IUnknown> next_surf = make_com_shared(static_cast<tt::IUnknown *>(raw_surf), false);
        std::shared_ptr<tt::IUnknown> old_surf;
        pthread_mutex_lock(&lock_);
        old_surf.swap(surf_);
        surf_.swap(next_surf);
        native_size_ = info.szNativeSize;
        aspect_ratio_ = info.szAspectRatio;
        pthread_mutex_unlock(&lock_);
        old_surf.reset();

        /* AllocateSurface does not grant the caller a ref; AllocPresenter owns it until FreeSurface. */
        *actual = back + 1;
        *surf = raw_surf;
        return S_OK;
    }
    HRESULT WINAPI FreeSurface(DWORD_PTR) override
    {
        std::shared_ptr<tt::IUnknown> old_surf;
        pthread_mutex_lock(&lock_);
        old_surf.swap(surf_);
        pthread_mutex_unlock(&lock_);
        old_surf.reset();
        return S_OK;
    }
    HRESULT WINAPI PrepareSurface(DWORD_PTR, void *, DWORD) override { return S_OK; }
    HRESULT WINAPI AdviseNotify(tt::IUnknown *n) override
    {
        if (n && !tt_probe_com_iface(n, 3, true)) return E_POINTER;
        std::shared_ptr<tt::IUnknown> next = make_com_shared(n);
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&lock_);
        old.swap(notify_);
        notify_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
};

HRESULT WINAPI AllocPresenterImage::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AllocPresenterImage::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AllocPresenterImage::Release() { return owner_->Release(); }
HRESULT WINAPI AllocPresenterWindowless::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AllocPresenterWindowless::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AllocPresenterWindowless::Release() { return owner_->Release(); }
HRESULT WINAPI AllocPresenterWindowless::GetNativeVideoSize(LONG *w, LONG *h, LONG *arw, LONG *arh)
{
    if (!w && !h && !arw && !arh) return E_POINTER;
    if ((w && !tt_mem_writable(w, sizeof(*w))) || (h && !tt_mem_writable(h, sizeof(*h))) ||
        (arw && !tt_mem_writable(arw, sizeof(*arw))) || (arh && !tt_mem_writable(arh, sizeof(*arh))))
        return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    SIZE ns = owner_->native_size_, ar = owner_->aspect_ratio_;
    pthread_mutex_unlock(&owner_->lock_);
    if (w) *w = ns.cx;
    if (h) *h = ns.cy;
    if (arw) *arw = ar.cx;
    if (arh) *arh = ar.cy;
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::SetVideoPosition(const RECT *src, const RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    if (src && !tt_mem_readable(src, sizeof(RECT))) return E_POINTER;
    if (dst && !tt_mem_readable(dst, sizeof(RECT))) return E_POINTER;
    RECT s{}, d{};
    if (src) memcpy(&s, src, sizeof(RECT));
    if (dst) memcpy(&d, dst, sizeof(RECT));
    if ((src && (s.right < s.left || s.bottom < s.top)) || (dst && (d.right < d.left || d.bottom < d.top)))
        return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    if (src) { owner_->src_rect_ = s; owner_->has_src_rect_ = true; }
    if (dst) { owner_->dst_rect_ = d; owner_->has_dst_rect_ = true; }
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::GetVideoPosition(RECT *src, RECT *dst)
{
    if (!src && !dst) return E_POINTER;
    if (src && !tt_mem_writable(src, sizeof(RECT))) return E_POINTER;
    if (dst && !tt_mem_writable(dst, sizeof(RECT))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    RECT def{ 0, 0, owner_->native_size_.cx, owner_->native_size_.cy };
    RECT s = owner_->has_src_rect_ ? owner_->src_rect_ : def;
    RECT d = owner_->has_dst_rect_ ? owner_->dst_rect_ : def;
    pthread_mutex_unlock(&owner_->lock_);
    if (src) *src = s;
    if (dst) *dst = d;
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::GetAspectRatioMode(DWORD *m)
{
    return locked_poke_field(owner_->lock_, owner_->ar_mode_, m);
}
HRESULT WINAPI AllocPresenterWindowless::SetAspectRatioMode(DWORD m)
{
    if (m > 1u) return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    owner_->ar_mode_ = m;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::SetVideoClippingWindow(HWND h)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->clip_hwnd_ = h;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::GetCurrentImage(BYTE **dib)
{
    if (!dib || !tt_mem_writable(dib, sizeof(*dib))) return E_POINTER;
    *dib = nullptr;
    SIZE ns{};
    pthread_mutex_lock(&owner_->lock_);
    ns = owner_->native_size_;
    pthread_mutex_unlock(&owner_->lock_);
    if (ns.cx <= 0 || ns.cy <= 0) return E_FAIL;
    uint64_t stride = 0, img_sz = 0;
    if (!tt_dib_size((uint64_t)(uint32_t)ns.cx, (uint64_t)(uint32_t)ns.cy, 32, &stride, &img_sz, 0x40000000ULL))
        return E_OUTOFMEMORY;
    size_t total = sizeof(BITMAPINFOHEADER_) + (size_t)img_sz;
    BYTE *buf = (BYTE *)co_zalloc(total);
    if (!buf) return E_OUTOFMEMORY;
    BITMAPINFOHEADER_ bih{};
    bih.biSize = sizeof(bih);
    bih.biWidth = ns.cx;
    bih.biHeight = ns.cy;
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biSizeImage = (DWORD)img_sz;
    memcpy(buf, &bih, sizeof(bih));
    *dib = buf;
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::SetBorderColor(DWORD c)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->border_clr_ = c;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::GetBorderColor(DWORD *c)
{
    return locked_poke_field(owner_->lock_, owner_->border_clr_, c);
}
HRESULT WINAPI AllocPresenterWindowless::SetColorKey(DWORD c)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->color_key_ = c;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AllocPresenterWindowless::GetColorKey(DWORD *c)
{
    return locked_poke_field(owner_->lock_, owner_->color_key_, c);
}

/* ================================================================== quartz: FilterMapper & FilterMapper2 */

class EnumRegFiltersImpl final : public tt::Com<EnumRegFiltersImpl, IEnumRegFilters_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<FilterRegEntry> items_;
    size_t pos_ = 0;

    explicit EnumRegFiltersImpl(std::vector<FilterRegEntry> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    ~EnumRegFiltersImpl() { pthread_mutex_destroy(&lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IEnumRegFilters_) {
            AddRef();
            *out = static_cast<IEnumRegFilters_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG cFilters, REGFILTER_ **apRegFilter, ULONG *pcFetched) override
    {
        if (pcFetched) {
            if (!tt_mem_writable(pcFetched, sizeof(*pcFetched))) return E_POINTER;
            *pcFetched = 0;
        }
        if (cFilters > 1 && !pcFetched) return E_INVALIDARG;
        if (cFilters > 0) {
            size_t bytes = 0;
            if (!apRegFilter || !tt::checked_mul((size_t)cFilters, sizeof(REGFILTER_ *), &bytes) || !tt_mem_writable(apRegFilter, bytes))
                return E_POINTER;
        }
        size_t start_pos = 0, want = 0;
        {
            tt::ScopedLock l(lock_);
            start_pos = pos_;
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            want = (size_t)cFilters < avail ? (size_t)cFilters : avail;
            pos_ += want;
        }
        ULONG got = 0;
        for (size_t idx = 0; idx < want; ++idx) {
            const FilterRegEntry &e = items_[start_pos + idx];
            size_t name_bytes = 0, total = 0;
            BYTE *buf = nullptr;
            if (tt::checked_mul(e.name.size() + 1, sizeof(WCHAR), &name_bytes) &&
                tt::checked_add(sizeof(REGFILTER_), name_bytes, &total))
                buf = (BYTE *)co_zalloc(total);
            if (!buf) {
                for (ULONG k = 0; k < got; ++k) { tt_CoTaskMemFree(apRegFilter[k]); apRegFilter[k] = nullptr; }
                tt::ScopedLock l(lock_);
                if (pos_ == start_pos + want) pos_ = start_pos;
                return E_OUTOFMEMORY;
            }
            REGFILTER_ *rf = (REGFILTER_ *)buf;
            rf->Clsid = e.clsid;
            rf->Name = (WCHAR *)(buf + sizeof(REGFILTER_));
            if (!e.name.empty()) memcpy(rf->Name, e.name.data(), e.name.size() * sizeof(WCHAR));
            rf->Name[e.name.size()] = 0;
            apRegFilter[got++] = rf;
        }
        if (pcFetched) *pcFetched = got;
        return got == cFilters ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG cFilters) override
    {
        pthread_mutex_lock(&lock_);
        size_t rem = pos_ < items_.size() ? items_.size() - pos_ : 0;
        bool ok = cFilters <= rem;
        pos_ += ok ? (size_t)cFilters : rem;
        pthread_mutex_unlock(&lock_);
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&lock_);
        pos_ = 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumRegFilters_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = nullptr;
        pthread_mutex_lock(&lock_);
        std::vector<FilterRegEntry> copy = items_;
        size_t p = pos_;
        pthread_mutex_unlock(&lock_);
        auto *cl = new (std::nothrow) EnumRegFiltersImpl(std::move(copy), p);
        if (!cl) return E_OUTOFMEMORY;
        *ppEnum = cl;
        return S_OK;
    }
};

static bool guid_matches(const GUID &filter_g, const GUID &want_g, bool exact)
{
    if (want_g == GUID_NULL_) return true;
    if (!exact && filter_g == GUID_NULL_) return true;
    return filter_g == want_g;
}

class FilterMapper2Impl;
class FilterMapper1TearOff final : public IFilterMapper_ {
public:
    FilterMapper2Impl *owner_;
    explicit FilterMapper1TearOff(FilterMapper2Impl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI RegisterFilter(GUID clsid, const WCHAR *Name, DWORD dwMerit) override;
    HRESULT WINAPI RegisterFilterInstance(GUID clsid, const WCHAR *Name, GUID *MRId) override;
    HRESULT WINAPI RegisterPin(GUID Filter, const WCHAR *Name, BOOL bRendered, BOOL bOutput, BOOL bZero, BOOL bMany, GUID ConnectsToFilter, const WCHAR *ConnectsToPin) override;
    HRESULT WINAPI RegisterPinType(GUID clsFilter, const WCHAR *strName, GUID clsMajorType, GUID clsSubType) override;
    HRESULT WINAPI UnregisterFilter(GUID Filter) override;
    HRESULT WINAPI UnregisterFilterInstance(GUID MRId) override;
    HRESULT WINAPI UnregisterPin(GUID Filter, const WCHAR *Name) override;
    HRESULT WINAPI EnumMatchingFilters(IEnumRegFilters_ **ppEnum, DWORD dwMerit, BOOL bInputNeeded, GUID clsInMaj, GUID clsInSub, BOOL bRender, BOOL bOutputNeeded, GUID clsOutMaj, GUID clsOutSub) override;
};

class FilterDataTearOff final : public IAMFilterData_ {
public:
    FilterMapper2Impl *owner_;
    explicit FilterDataTearOff(FilterMapper2Impl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI ParseFilterData(BYTE *rgbFilterData, ULONG cb, BYTE **ppRegFilter2) override
    {
        if (!ppRegFilter2 || !tt_mem_writable(ppRegFilter2, sizeof(*ppRegFilter2))) return E_POINTER;
        *ppRegFilter2 = nullptr;
        /* Windows IAMFilterData::ParseFilterData returns a pointer to a REGFILTER2* slot so
         * callers read `*(REGFILTER2 **)ppRegFilter2` and free it with CoTaskMemFree.
         * The slot lives at the tail of the single CoTaskMemAlloc block, so releasing
         * IAMFilterData or parsing multiple blobs concurrently never invalidates or clobbers it. */
        return parse_filter_data_blob(rgbFilterData, cb, ppRegFilter2);
    }
    HRESULT WINAPI CreateFilterData(const REGFILTER2_ *prf2, BYTE **prgbFilterData, ULONG *pcb) override
    {
        if (!prgbFilterData || !tt_mem_writable(prgbFilterData, sizeof(*prgbFilterData)) ||
            !pcb || !tt_mem_writable(pcb, sizeof(*pcb)))
            return E_POINTER;
        *prgbFilterData = nullptr;
        *pcb = 0;
        std::vector<BYTE> blob;
        HRESULT hr = build_filter_data_blob(prf2, &blob);
        if (hr < 0) return hr;
        BYTE *mem = (BYTE *)tt_CoTaskMemAlloc(blob.empty() ? 1 : blob.size());
        if (!mem) return E_OUTOFMEMORY;
        if (!blob.empty()) memcpy(mem, blob.data(), blob.size());
        *prgbFilterData = mem;
        *pcb = (ULONG)blob.size();
        return S_OK;
    }
};

class FilterMapper2Impl final : public tt::AggCom<FilterMapper2Impl, IFilterMapper3_> {
public:
    FilterMapper1TearOff fm1_{ this };
    FilterDataTearOff fdata_{ this };

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IFilterMapper2_ || g == IID_IFilterMapper3_) {
            AddRef();
            *out = static_cast<IFilterMapper3_ *>(this);
            return S_OK;
        }
        if (g == IID_IFilterMapper_) {
            AddRef();
            *out = static_cast<IFilterMapper_ *>(&fm1_);
            return S_OK;
        }
        if (g == IID_IAMFilterData_) {
            AddRef();
            *out = static_cast<IAMFilterData_ *>(&fdata_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreateCategory(const GUID &clsidCategory, DWORD dwCategoryMerit, const WCHAR *Description) override
    {
        (void)dwCategoryMerit;
        if (!tt_mem_readable(&clsidCategory, sizeof(GUID))) return E_POINTER;
        if (!Description) return E_POINTER;
        std::u16string d;
        if (!safe_read_wstr(Description, 512, &d)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI UnregisterFilter(const GUID *pclsidCategory, const WCHAR *szInstance, const GUID &Filter) override
    {
        (void)szInstance;
        if (!tt_mem_readable(&Filter, sizeof(GUID))) return E_POINTER;
        GUID f{}, cat = CLSID_LegacyAmFilterCategory;
        memcpy(&f, &Filter, sizeof(GUID));
        if (pclsidCategory) {
            if (!tt_mem_readable(pclsidCategory, sizeof(GUID))) return E_POINTER;
            memcpy(&cat, pclsidCategory, sizeof(GUID));
        }
        pthread_mutex_lock(&g_reg_lock);
        seed_builtin_filters_locked();
        bool found = false;
        for (auto it = g_reg_filters.begin(); it != g_reg_filters.end(); ) {
            if (it->clsid == f && it->category == cat) {
                it = g_reg_filters.erase(it);
                found = true;
            } else {
                ++it;
            }
        }
        pthread_mutex_unlock(&g_reg_lock);
        return found ? S_OK : HRESULT(0x80070002);
    }

    HRESULT register_filter_impl(const GUID &clsidFilter, const WCHAR *Name, ttcom::IMoniker **ppMoniker,
                                 const GUID *pclsidCategory, const WCHAR *szInstance, const REGFILTER2_ *prf2, bool legacy)
    {
        (void)szInstance;
        if (ppMoniker) {
            if (!tt_mem_writable(ppMoniker, sizeof(*ppMoniker))) return E_POINTER;
            *ppMoniker = nullptr;
        }
        if (!tt_mem_readable(&clsidFilter, sizeof(GUID)) || !Name) return E_POINTER;
        std::u16string nm;
        if (!safe_read_wstr(Name, 512, &nm)) return E_POINTER;
        GUID f{}, cat = CLSID_LegacyAmFilterCategory;
        memcpy(&f, &clsidFilter, sizeof(GUID));
        if (pclsidCategory) {
            if (!tt_mem_readable(pclsidCategory, sizeof(GUID))) return E_POINTER;
            memcpy(&cat, pclsidCategory, sizeof(GUID));
        }
        FilterRegEntry e{};
        e.clsid = f;
        e.category = cat;
        e.name = nm;
        e.merit = 0x600000;
        e.legacy = legacy;
        if (prf2) {
            REGFILTER2_ rf2{};
            if (!tt_peek_copy(&rf2, prf2, sizeof(rf2))) return E_POINTER;
            e.merit = rf2.dwMerit;
            auto copy_pin_mt = [](const REGPINTYPES_ *lp, ULONG nmt, GUID &maj, GUID &sub) {
                if (!nmt || !lp) return;
                REGPINTYPES_ rpt{};
                if (!tt_peek_copy(&rpt, lp, sizeof(rpt))) return;
                if (rpt.clsMajorType) tt_peek_copy(&maj, rpt.clsMajorType, sizeof(GUID));
                if (rpt.clsMinorType) tt_peek_copy(&sub, rpt.clsMinorType, sizeof(GUID));
            };
            if (rf2.dwVersion == 1 && rf2.cPins > 0) {
                size_t pb = 0;
                if (rf2.cPins > 64) return E_INVALIDARG;
                if (!rf2.rgPins || !tt::checked_mul((size_t)rf2.cPins, sizeof(REGFILTERPINS_), &pb))
                    return E_POINTER;
                REGFILTERPINS_ pins_snap[64];
                if (!tt_peek_copy(pins_snap, rf2.rgPins, pb)) return E_POINTER;
                for (ULONG i = 0; i < rf2.cPins; ++i) {
                    const auto &p = pins_snap[i];
                    if (p.bOutput) {
                        e.has_output = true;
                        copy_pin_mt(p.lpMediaType, p.nMediaTypes, e.out_major, e.out_sub);
                    } else {
                        e.has_input = true;
                        if (p.bRendered) e.is_renderer = true;
                        copy_pin_mt(p.lpMediaType, p.nMediaTypes, e.in_major, e.in_sub);
                    }
                }
            } else if (rf2.dwVersion == 2 && rf2.cPins2 > 0) {
                size_t pb = 0;
                if (rf2.cPins2 > 64) return E_INVALIDARG;
                if (!rf2.rgPins2 || !tt::checked_mul((size_t)rf2.cPins2, sizeof(REGFILTERPINS2_), &pb))
                    return E_POINTER;
                REGFILTERPINS2_ pins_snap[64];
                if (!tt_peek_copy(pins_snap, rf2.rgPins2, pb)) return E_POINTER;
                for (ULONG i = 0; i < rf2.cPins2; ++i) {
                    const auto &p = pins_snap[i];
                    if (p.dwFlags & 0x8 /* REG_PINFLAG_B_OUTPUT */) {
                        e.has_output = true;
                        copy_pin_mt(p.lpMediaType, p.nMediaTypes, e.out_major, e.out_sub);
                    } else {
                        e.has_input = true;
                        if (p.dwFlags & 0x2 /* REG_PINFLAG_B_RENDERER */) e.is_renderer = true;
                        copy_pin_mt(p.lpMediaType, p.nMediaTypes, e.in_major, e.in_sub);
                    }
                }
            }
        }
        pthread_mutex_lock(&g_reg_lock);
        seed_builtin_filters_locked();
        bool replaced = false;
        for (auto &cur : g_reg_filters) {
            if (cur.clsid == f && cur.category == cat) { cur = e; replaced = true; break; }
        }
        if (!replaced) g_reg_filters.push_back(e);
        pthread_mutex_unlock(&g_reg_lock);
        if (ppMoniker) {
            *ppMoniker = make_filter_moniker(cat, f, legacy ? guid_to_u16(f) : nm, {}, legacy);
            if (!*ppMoniker) return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    HRESULT WINAPI RegisterFilter(const GUID &clsidFilter, const WCHAR *Name, ttcom::IMoniker **ppMoniker,
                                  const GUID *pclsidCategory, const WCHAR *szInstance, const REGFILTER2_ *prf2) override
    {
        return register_filter_impl(clsidFilter, Name, ppMoniker, pclsidCategory, szInstance, prf2, false);
    }

    HRESULT WINAPI EnumMatchingFilters(ttcom::IEnumMoniker **ppEnum, DWORD dwFlags, BOOL bExactMatch, DWORD dwMerit,
                                       BOOL bInputNeeded, DWORD cInputTypes, const GUID *pInputTypes,
                                       const REGPINMEDIUM_ *pMedIn, const GUID *pPinCategoryIn,
                                       BOOL bRender, BOOL bOutputNeeded, DWORD cOutputTypes, const GUID *pOutputTypes,
                                       const REGPINMEDIUM_ *pMedOut, const GUID *pPinCategoryOut) override
    {
        (void)dwFlags; (void)pMedIn; (void)pPinCategoryIn; (void)pMedOut; (void)pPinCategoryOut;
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = nullptr;
        std::vector<GUID> in_types, out_types;
        if (cInputTypes > 0) {
            if (cInputTypes > 4096u) return E_INVALIDARG;
            size_t cnt = 0, bytes = 0;
            if (!pInputTypes || !tt::checked_mul((size_t)cInputTypes, 2u, &cnt) ||
                !tt::checked_mul(cnt, sizeof(GUID), &bytes) || !tt_mem_readable(pInputTypes, bytes))
                return E_POINTER;
            in_types.resize(cnt);
            memcpy(in_types.data(), pInputTypes, bytes);
        }
        if (cOutputTypes > 0) {
            if (cOutputTypes > 4096u) return E_INVALIDARG;
            size_t cnt = 0, bytes = 0;
            if (!pOutputTypes || !tt::checked_mul((size_t)cOutputTypes, 2u, &cnt) ||
                !tt::checked_mul(cnt, sizeof(GUID), &bytes) || !tt_mem_readable(pOutputTypes, bytes))
                return E_POINTER;
            out_types.resize(cnt);
            memcpy(out_types.data(), pOutputTypes, bytes);
        }

        std::vector<FilterRegEntry> matched;
        pthread_mutex_lock(&g_reg_lock);
        seed_builtin_filters_locked();
        for (const auto &e : g_reg_filters) {
            if (e.merit < dwMerit) continue;
            if (bInputNeeded && !e.has_input) continue;
            if (bRender && !e.is_renderer) continue;
            if (bOutputNeeded && !e.has_output) continue;
            if (cInputTypes > 0) {
                bool ok = false;
                for (DWORD i = 0; i < cInputTypes; ++i) {
                    if (guid_matches(e.in_major, in_types[i * 2], bExactMatch != 0) &&
                        guid_matches(e.in_sub, in_types[i * 2 + 1], bExactMatch != 0)) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) continue;
            }
            if (cOutputTypes > 0) {
                bool ok = false;
                for (DWORD i = 0; i < cOutputTypes; ++i) {
                    if (guid_matches(e.out_major, out_types[i * 2], bExactMatch != 0) &&
                        guid_matches(e.out_sub, out_types[i * 2 + 1], bExactMatch != 0)) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) continue;
            }
            matched.push_back(e);
        }
        pthread_mutex_unlock(&g_reg_lock);

        struct RankedMoniker {
            DWORD merit;
            DeviceMonikerImpl *moniker;
        };
        std::vector<RankedMoniker> ranked;
        ranked.reserve(matched.size() + 8);
        for (const auto &e : matched) {
            std::vector<PropEntry> extra;
            std::vector<BYTE> fdata = make_filter_data_for_entry(e);
            if (!fdata.empty()) {
                extra.push_back({ u"FilterData", (VARTYPE)(VT_ARRAY | VT_UI1), {}, 0, std::move(fdata) });
            }
            std::u16string friendly = e.name.empty() ? guid_to_u16(e.clsid) : e.name;
            if (auto *m = make_filter_moniker(e.category, e.clsid, friendly, std::move(extra), e.legacy))
                ranked.push_back({ e.merit, m });
        }
        /* Windows FilterMapper2 enumerates DMOs at MERIT_NORMAL + 0x800 (0x600800) sorted by merit. */
        static constexpr DWORD kDmoMerit = 0x600800u;
        if (!bRender && dwMerit <= kDmoMerit) {
            static const GUID kDmoCats[7] = {
                { 0x57f2db8b, 0xe6bb, 0x4513, { 0x9d, 0x43, 0xdc, 0xd2, 0xa6, 0x59, 0x31, 0x25 } }, /* AUDIO_DECODER */
                { 0x33d9a761, 0x90c8, 0x11d0, { 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } }, /* AUDIO_ENCODER */
                { 0x4a69b442, 0x28be, 0x4991, { 0x96, 0x9c, 0xb5, 0x00, 0xad, 0xf5, 0xd8, 0xa8 } }, /* VIDEO_DECODER */
                { 0x33d9a760, 0x90c8, 0x11d0, { 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } }, /* VIDEO_ENCODER */
                { 0xf3602b3f, 0x0592, 0x48df, { 0xa4, 0xcd, 0x67, 0x47, 0x21, 0xe7, 0xeb, 0xeb } }, /* AUDIO_EFFECT */
                { 0xd990ee14, 0x776c, 0x4723, { 0xbe, 0x46, 0x3d, 0xa2, 0xf5, 0x6f, 0x10, 0xb9 } }, /* VIDEO_EFFECT */
                { 0xf665aaba, 0x3e09, 0x4920, { 0xaa, 0x5f, 0x21, 0x98, 0x11, 0x14, 0x8f, 0x09 } }, /* AUDIO_CAPTURE_EFFECT */
            };
            std::vector<std::pair<GUID, GUID>> seen_dmos;
            auto append_dmo = [&](const GUID &cat, const GUID &dclsid) {
                for (const auto &p : seen_dmos)
                    if (p.first == dclsid && p.second == cat) return;
                seen_dmos.push_back({ dclsid, cat });
                std::u16string disp = u"@device:dmo:" + guid_to_u16(dclsid) + guid_to_u16(cat);
                if (auto *m = new (std::nothrow) DeviceMonikerImpl(cat, dclsid, std::move(disp), {}, true))
                    ranked.push_back({ kDmoMerit, m });
            };
            /* Built-in DMOs implemented by Titania (types & names queried via msdmo!DMOGetTypes/DMOGetName). */
            struct BuiltinDmo { GUID clsid; size_t cat_idx; };
            static const BuiltinDmo kBuiltinDmos[] = {
                { { 0x82d353df, 0x90bd, 0x4382, { 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34 } }, 2 },
                { { 0x2eeb4adf, 0x4578, 0x4d10, { 0xbc, 0xa7, 0xbb, 0x95, 0x5f, 0x56, 0x32, 0x0a } }, 0 },
                { { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a } }, 0 },
                { { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } }, 5 },
                { { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } }, 4 },
                { { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05 } }, 5 },
                { { 0x745057c7, 0xf353, 0x4f2d, { 0xa7, 0xee, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0e } }, 6 },
            };
            struct DmoPartialMt { GUID type, subtype; };
            typedef HRESULT (WINAPI *dmo_get_types_t)(const GUID *, ULONG, ULONG *, DmoPartialMt *, ULONG, ULONG *, DmoPartialMt *);
            auto fn_dmo_types = (cInputTypes || cOutputTypes) ? (dmo_get_types_t)tt_builtin_lookup("msdmo", "DMOGetTypes") : nullptr;
            auto dmo_types_match = [&](const DmoPartialMt *mts, ULONG n_mts, const std::vector<GUID> &want) {
                for (size_t i = 0; i + 1 < want.size(); i += 2) {
                    for (ULONG j = 0; j < n_mts; ++j) {
                        if (guid_matches(mts[j].type, want[i], bExactMatch != 0) &&
                            guid_matches(mts[j].subtype, want[i + 1], bExactMatch != 0))
                            return true;
                    }
                }
                return false;
            };
            for (const auto &d : kBuiltinDmos) {
                if (cInputTypes || cOutputTypes) {
                    if (!fn_dmo_types) continue;
                    DmoPartialMt in_mt[32], out_mt[32];
                    ULONG n_in = 0, n_out = 0;
                    if (fn_dmo_types(&d.clsid, cInputTypes ? 32u : 0u, cInputTypes ? &n_in : nullptr, cInputTypes ? in_mt : nullptr,
                                     cOutputTypes ? 32u : 0u, cOutputTypes ? &n_out : nullptr, cOutputTypes ? out_mt : nullptr) < 0)
                        continue;
                    if (cInputTypes && !dmo_types_match(in_mt, n_in, in_types)) continue;
                    if (cOutputTypes && !dmo_types_match(out_mt, n_out, out_types)) continue;
                }
                append_dmo(kDmoCats[d.cat_idx], d.clsid);
            }
            typedef HRESULT (WINAPI *dmo_enum_t)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, IEnumDMO_ds **);
            auto fn_dmo_enum = (dmo_enum_t)tt_builtin_lookup("msdmo", "DMOEnum");
            if (fn_dmo_enum) {
                const void *pin = in_types.empty() ? nullptr : in_types.data();
                const void *pout = out_types.empty() ? nullptr : out_types.data();
                for (const GUID &cat : kDmoCats) {
                    IEnumDMO_ds *ed = nullptr;
                    if (fn_dmo_enum(&cat, 0, cInputTypes, pin, cOutputTypes, pout, &ed) >= 0 && ed) {
                        GUID dclsid{};
                        WCHAR *dname = nullptr;
                        DWORD fetched = 0;
                        while (ed->Next(1, &dclsid, &dname, &fetched) == S_OK && fetched == 1) {
                            if (dname) { tt_CoTaskMemFree(dname); dname = nullptr; }
                            append_dmo(cat, dclsid);
                        }
                        ed->Release();
                    }
                }
            }
        }
        std::stable_sort(ranked.begin(), ranked.end(), [](const RankedMoniker &a, const RankedMoniker &b) {
            return a.merit > b.merit;
        });
        std::vector<DeviceMonikerImpl *> monikers;
        monikers.reserve(ranked.size());
        for (const auto &r : ranked) monikers.push_back(r.moniker);
        auto *en = new (std::nothrow) DeviceEnumMoniker(std::move(monikers));
        if (!en) {
            for (auto *m : monikers) if (m) m->Release();
            return E_OUTOFMEMORY;
        }
        *ppEnum = en;
        return S_OK;
    }

    HRESULT WINAPI GetICreateDevEnum(ICreateDevEnum_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = new (std::nothrow) SystemDeviceEnumImpl();
        return *ppEnum ? S_OK : E_OUTOFMEMORY;
    }
};

HRESULT WINAPI FilterMapper1TearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI FilterMapper1TearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI FilterMapper1TearOff::Release() { return owner_->Release(); }
HRESULT WINAPI FilterMapper1TearOff::RegisterFilter(GUID clsid, const WCHAR *Name, DWORD dwMerit)
{
    REGFILTER2_ rf{};
    rf.dwVersion = 1;
    rf.dwMerit = dwMerit;
    return owner_->register_filter_impl(clsid, Name, nullptr, &CLSID_LegacyAmFilterCategory, nullptr, &rf, true);
}
HRESULT WINAPI FilterMapper1TearOff::RegisterFilterInstance(GUID clsid, const WCHAR *, GUID *MRId)
{
    if (!MRId || !tt_mem_writable(MRId, sizeof(GUID))) return E_POINTER;
    *MRId = clsid;
    return S_OK;
}
HRESULT WINAPI FilterMapper1TearOff::RegisterPin(GUID Filter, const WCHAR *Name, BOOL bRendered, BOOL bOutput, BOOL, BOOL, GUID, const WCHAR *)
{
    if (!Name) return E_POINTER;
    std::u16string s;
    if (!safe_read_wstr(Name, 256, &s)) return E_POINTER;
    pthread_mutex_lock(&g_reg_lock);
    seed_builtin_filters_locked();
    for (auto &cur : g_reg_filters) {
        if (cur.clsid == Filter && cur.category == CLSID_LegacyAmFilterCategory) {
            bool found_pin = false;
            for (auto &rp : cur.reg_pins) {
                if (rp.name == s) { rp.is_output = bOutput != 0; rp.is_renderer = bRendered != 0; found_pin = true; break; }
            }
            if (!found_pin) cur.reg_pins.push_back({ s, bOutput != 0, bRendered != 0 });
            bool hi = false, ho = false, hr = false;
            for (const auto &rp : cur.reg_pins) {
                if (rp.is_output) ho = true;
                else { hi = true; if (rp.is_renderer) hr = true; }
            }
            cur.has_input = hi; cur.has_output = ho; cur.is_renderer = hr;
            if (!hi) { cur.in_major = GUID_NULL_; cur.in_sub = GUID_NULL_; }
            if (!ho) { cur.out_major = GUID_NULL_; cur.out_sub = GUID_NULL_; }
            break;
        }
    }
    pthread_mutex_unlock(&g_reg_lock);
    return S_OK;
}
HRESULT WINAPI FilterMapper1TearOff::RegisterPinType(GUID clsFilter, const WCHAR *strName, GUID clsMajorType, GUID clsSubType)
{
    if (!strName) return E_POINTER;
    std::u16string s;
    if (!safe_read_wstr(strName, 256, &s)) return E_POINTER;
    pthread_mutex_lock(&g_reg_lock);
    seed_builtin_filters_locked();
    for (auto &cur : g_reg_filters) {
        if (cur.clsid == clsFilter && cur.category == CLSID_LegacyAmFilterCategory) {
            bool is_out = false;
            for (const auto &rp : cur.reg_pins) {
                if (rp.name == s) { is_out = rp.is_output; break; }
            }
            if (is_out) { cur.has_output = true; cur.out_major = clsMajorType; cur.out_sub = clsSubType; }
            else { cur.has_input = true; cur.in_major = clsMajorType; cur.in_sub = clsSubType; }
            break;
        }
    }
    pthread_mutex_unlock(&g_reg_lock);
    return S_OK;
}
HRESULT WINAPI FilterMapper1TearOff::UnregisterFilter(GUID Filter)
{
    return owner_->UnregisterFilter(&CLSID_LegacyAmFilterCategory, nullptr, Filter);
}
HRESULT WINAPI FilterMapper1TearOff::UnregisterFilterInstance(GUID) { return S_OK; }
HRESULT WINAPI FilterMapper1TearOff::UnregisterPin(GUID Filter, const WCHAR *Name)
{
    if (!Name) return E_POINTER;
    std::u16string s;
    if (!safe_read_wstr(Name, 256, &s)) return E_POINTER;
    pthread_mutex_lock(&g_reg_lock);
    seed_builtin_filters_locked();
    for (auto &cur : g_reg_filters) {
        if (cur.clsid == Filter && cur.category == CLSID_LegacyAmFilterCategory) {
            for (auto it = cur.reg_pins.begin(); it != cur.reg_pins.end(); ++it) {
                if (it->name == s) { cur.reg_pins.erase(it); break; }
            }
            bool hi = false, ho = false, hr = false;
            for (const auto &rp : cur.reg_pins) {
                if (rp.is_output) ho = true;
                else { hi = true; if (rp.is_renderer) hr = true; }
            }
            cur.has_input = hi; cur.has_output = ho; cur.is_renderer = hr;
            if (!hi) { cur.in_major = GUID_NULL_; cur.in_sub = GUID_NULL_; }
            if (!ho) { cur.out_major = GUID_NULL_; cur.out_sub = GUID_NULL_; }
            break;
        }
    }
    pthread_mutex_unlock(&g_reg_lock);
    return S_OK;
}
HRESULT WINAPI FilterMapper1TearOff::EnumMatchingFilters(IEnumRegFilters_ **ppEnum, DWORD dwMerit, BOOL bInputNeeded,
                                                         GUID clsInMaj, GUID clsInSub, BOOL bRender, BOOL bOutputNeeded,
                                                         GUID clsOutMaj, GUID clsOutSub)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
    *ppEnum = nullptr;
    std::vector<FilterRegEntry> matched;
    pthread_mutex_lock(&g_reg_lock);
    seed_builtin_filters_locked();
    for (const auto &e : g_reg_filters) {
        if (e.merit < dwMerit) continue;
        if (bInputNeeded && !e.has_input) continue;
        if (bRender && !e.is_renderer) continue;
        if (bOutputNeeded && !e.has_output) continue;
        if (bInputNeeded && (!guid_matches(e.in_major, clsInMaj, false) || !guid_matches(e.in_sub, clsInSub, false))) continue;
        if (bOutputNeeded && (!guid_matches(e.out_major, clsOutMaj, false) || !guid_matches(e.out_sub, clsOutSub, false))) continue;
        matched.push_back(e);
    }
    pthread_mutex_unlock(&g_reg_lock);
    std::sort(matched.begin(), matched.end(), [](const FilterRegEntry &a, const FilterRegEntry &b) {
        return a.merit > b.merit;
    });
    *ppEnum = new (std::nothrow) EnumRegFiltersImpl(std::move(matched));
    return *ppEnum ? S_OK : E_OUTOFMEMORY;
}

/* ================================================================== quartz: SeekingPassThru */

class SeekingPassThruImpl;
class SeekingPassThruSeeking final : public IMediaSeeking_ {
public:
    SeekingPassThruImpl *owner_;
    explicit SeekingPassThruSeeking(SeekingPassThruImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    IMediaSeeking_ *upstream();
    HRESULT WINAPI GetCapabilities(DWORD *c) override;
    HRESULT WINAPI CheckCapabilities(DWORD *c) override;
    HRESULT WINAPI IsFormatSupported(const GUID *f) override;
    HRESULT WINAPI QueryPreferredFormat(GUID *f) override;
    HRESULT WINAPI GetTimeFormat(GUID *f) override;
    HRESULT WINAPI IsUsingTimeFormat(const GUID *f) override;
    HRESULT WINAPI SetTimeFormat(const GUID *f) override;
    HRESULT WINAPI GetDuration(LONGLONG *d) override;
    HRESULT WINAPI GetStopPosition(LONGLONG *s) override;
    HRESULT WINAPI GetCurrentPosition(LONGLONG *c) override;
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf) override;
    HRESULT WINAPI SetPositions(LONGLONG *c, DWORD cf, LONGLONG *st, DWORD sf) override;
    HRESULT WINAPI GetPositions(LONGLONG *c, LONGLONG *st) override;
    HRESULT WINAPI GetAvailable(LONGLONG *e, LONGLONG *l) override;
    HRESULT WINAPI SetRate(double r) override;
    HRESULT WINAPI GetRate(double *r) override;
    HRESULT WINAPI GetPreroll(LONGLONG *p) override;
};

class SeekingPassThruPosition final : public IMediaPosition_ {
public:
    SeekingPassThruImpl *owner_;
    explicit SeekingPassThruPosition(SeekingPassThruImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    DS_DISPATCH_STUBS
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

HRESULT WINAPI FilterDataTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI FilterDataTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI FilterDataTearOff::Release() { return owner_->Release(); }

class SeekingPassThruImpl final : public tt::AggCom<SeekingPassThruImpl, ISeekingPassThru_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<IPin_> pin_;
    BOOL renderer_ = FALSE;
    double rate_ = 1.0;
    SeekingPassThruSeeking seeking_{ this };
    SeekingPassThruPosition pos_{ this };

    ~SeekingPassThruImpl()
    {
        pin_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_ISeekingPassThru_) {
            AddRef();
            *out = static_cast<ISeekingPassThru_ *>(this);
            return S_OK;
        }
        if (g == IID_IMediaSeeking) {
            AddRef();
            *out = static_cast<IMediaSeeking_ *>(&seeking_);
            return S_OK;
        }
        if (g == IID_IMediaPosition) {
            AddRef();
            *out = static_cast<IMediaPosition_ *>(&pos_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Init(BOOL bSupportRendering, IPin_ *pPin) override
    {
        if (!tt_probe_com_iface(pPin, 3, true)) return E_POINTER;
        std::shared_ptr<IPin_> next = make_com_shared(pPin);
        std::shared_ptr<IPin_> old;
        pthread_mutex_lock(&lock_);
        old.swap(pin_);
        pin_.swap(next);
        renderer_ = bSupportRendering;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
};

HRESULT WINAPI SeekingPassThruSeeking::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI SeekingPassThruSeeking::AddRef() { return owner_->AddRef(); }
ULONG WINAPI SeekingPassThruSeeking::Release() { return owner_->Release(); }
IMediaSeeking_ *SeekingPassThruSeeking::upstream()
{
    std::shared_ptr<IPin_> p;
    pthread_mutex_lock(&owner_->lock_);
    p = owner_->pin_;
    pthread_mutex_unlock(&owner_->lock_);
    if (!p) return nullptr;
    IPin_ *peer = nullptr;
    HRESULT hr = p->ConnectedTo(&peer);
    if (hr < 0 || !peer) return nullptr;
    IMediaSeeking_ *ms = nullptr;
    HRESULT qhr = peer->QueryInterface(IID_IMediaSeeking, (void **)&ms);
    peer->Release();
    return (qhr >= 0 && ms) ? ms : nullptr;
}
#define SPT_FWD(call, fallback) { IMediaSeeking_ *u = upstream(); if (u) { HRESULT hr_ = u->call; u->Release(); return hr_; } return fallback; }
HRESULT WINAPI SeekingPassThruSeeking::GetCapabilities(DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    SPT_FWD(GetCapabilities(c), (*c = 0, S_OK))
}
HRESULT WINAPI SeekingPassThruSeeking::CheckCapabilities(DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    SPT_FWD(CheckCapabilities(c), (*c = 0, E_NOTIMPL))
}
HRESULT WINAPI SeekingPassThruSeeking::IsFormatSupported(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(GUID))) return E_POINTER;
    SPT_FWD(IsFormatSupported(f), (*f == TIME_FORMAT_MEDIA_TIME ? S_OK : S_FALSE))
}
HRESULT WINAPI SeekingPassThruSeeking::QueryPreferredFormat(GUID *f)
{
    if (!f || !tt_mem_writable(f, sizeof(GUID))) return E_POINTER;
    SPT_FWD(QueryPreferredFormat(f), (*f = TIME_FORMAT_MEDIA_TIME, S_OK))
}
HRESULT WINAPI SeekingPassThruSeeking::GetTimeFormat(GUID *f)
{
    if (!f || !tt_mem_writable(f, sizeof(GUID))) return E_POINTER;
    SPT_FWD(GetTimeFormat(f), (*f = TIME_FORMAT_MEDIA_TIME, S_OK))
}
HRESULT WINAPI SeekingPassThruSeeking::IsUsingTimeFormat(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(GUID))) return E_POINTER;
    SPT_FWD(IsUsingTimeFormat(f), (*f == TIME_FORMAT_MEDIA_TIME ? S_OK : S_FALSE))
}
HRESULT WINAPI SeekingPassThruSeeking::SetTimeFormat(const GUID *f)
{
    if (!f || !tt_mem_readable(f, sizeof(GUID))) return E_POINTER;
    SPT_FWD(SetTimeFormat(f), (*f == TIME_FORMAT_MEDIA_TIME ? S_OK : E_NOTIMPL))
}
HRESULT WINAPI SeekingPassThruSeeking::GetDuration(LONGLONG *d)
{
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
    SPT_FWD(GetDuration(d), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::GetStopPosition(LONGLONG *s)
{
    if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
    SPT_FWD(GetStopPosition(s), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::GetCurrentPosition(LONGLONG *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    SPT_FWD(GetCurrentPosition(c), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    SPT_FWD(ConvertTimeFormat(t, tf, src, sf), (*t = src, S_OK))
}
HRESULT WINAPI SeekingPassThruSeeking::SetPositions(LONGLONG *c, DWORD cf, LONGLONG *st, DWORD sf)
{
    SPT_FWD(SetPositions(c, cf, st, sf), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::GetPositions(LONGLONG *c, LONGLONG *st)
{
    SPT_FWD(GetPositions(c, st), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::GetAvailable(LONGLONG *e, LONGLONG *l)
{
    SPT_FWD(GetAvailable(e, l), E_NOTIMPL)
}
HRESULT WINAPI SeekingPassThruSeeking::SetRate(double r)
{
    if (r <= 0.0) return E_INVALIDARG;
    IMediaSeeking_ *u = upstream();
    if (u) { HRESULT hr = u->SetRate(r); u->Release(); return hr; }
    pthread_mutex_lock(&owner_->lock_);
    owner_->rate_ = r;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI SeekingPassThruSeeking::GetRate(double *r)
{
    if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
    IMediaSeeking_ *u = upstream();
    if (u) { HRESULT hr = u->GetRate(r); u->Release(); return hr; }
    return locked_poke_field(owner_->lock_, owner_->rate_, r);
}
HRESULT WINAPI SeekingPassThruSeeking::GetPreroll(LONGLONG *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    SPT_FWD(GetPreroll(p), (*p = 0, S_OK))
}
#undef SPT_FWD

HRESULT WINAPI SeekingPassThruPosition::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI SeekingPassThruPosition::AddRef() { return owner_->AddRef(); }
ULONG WINAPI SeekingPassThruPosition::Release() { return owner_->Release(); }
HRESULT WINAPI SeekingPassThruPosition::get_Duration(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG d = 0;
    HRESULT hr = owner_->seeking_.GetDuration(&d);
    if (hr >= 0) *t = (double)d / 1e7;
    return hr;
}
HRESULT WINAPI SeekingPassThruPosition::put_CurrentPosition(REFTIME t)
{
    LONGLONG p = 0, st = 0;
    if (!safe_double_to_reftime(t, &p)) return E_INVALIDARG;
    return owner_->seeking_.SetPositions(&p, AM_SEEKING_AbsolutePositioning, &st, AM_SEEKING_NoPositioning);
}
HRESULT WINAPI SeekingPassThruPosition::get_CurrentPosition(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = owner_->seeking_.GetCurrentPosition(&p);
    if (hr >= 0) *t = (double)p / 1e7;
    return hr;
}
HRESULT WINAPI SeekingPassThruPosition::get_StopTime(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = owner_->seeking_.GetStopPosition(&p);
    if (hr >= 0) *t = (double)p / 1e7;
    return hr;
}
HRESULT WINAPI SeekingPassThruPosition::put_StopTime(REFTIME t)
{
    LONGLONG c = 0, p = 0;
    if (!safe_double_to_reftime(t, &p)) return E_INVALIDARG;
    return owner_->seeking_.SetPositions(&c, AM_SEEKING_NoPositioning, &p, AM_SEEKING_AbsolutePositioning);
}
HRESULT WINAPI SeekingPassThruPosition::get_PrerollTime(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = owner_->seeking_.GetPreroll(&p);
    if (hr >= 0) *t = (double)p / 1e7;
    return hr;
}
HRESULT WINAPI SeekingPassThruPosition::put_PrerollTime(REFTIME) { return E_NOTIMPL; }
HRESULT WINAPI SeekingPassThruPosition::put_Rate(double r) { return owner_->seeking_.SetRate(r); }
HRESULT WINAPI SeekingPassThruPosition::get_Rate(double *r) { return owner_->seeking_.GetRate(r); }
HRESULT WINAPI SeekingPassThruPosition::CanSeekForward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekForwards;
    *v = owner_->seeking_.CheckCapabilities(&c) == S_OK ? -1 : 0;
    return S_OK;
}
HRESULT WINAPI SeekingPassThruPosition::CanSeekBackward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekBackwards;
    *v = owner_->seeking_.CheckCapabilities(&c) == S_OK ? -1 : 0;
    return S_OK;
}

/* ================================================================== amstream (5 classes) */

class AMAudioDataImpl final : public tt::AggCom<AMAudioDataImpl, IAudioData_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    BYTE *data_ = nullptr;
    bool owned_ = false;
    DWORD size_ = 0;
    DWORD actual_ = 0;
    WAVEFORMATEX_DS fmt_{};

    AMAudioDataImpl()
    {
        fmt_.wFormatTag = 1; /* WAVE_FORMAT_PCM */
        fmt_.nChannels = 1;
        fmt_.nSamplesPerSec = 11025;
        fmt_.wBitsPerSample = 16;
        fmt_.nBlockAlign = 2;
        fmt_.nAvgBytesPerSec = 22050;
        fmt_.cbSize = 0;
    }
    ~AMAudioDataImpl()
    {
        if (owned_ && data_) tt_heap_free(data_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IAudioData_) {
            AddRef();
            *out = static_cast<IAudioData_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetBuffer(DWORD cbSize, BYTE *pbData, DWORD dwFlags) override
    {
        if (cbSize == 0 || dwFlags != 0) return E_INVALIDARG;
        BYTE *new_buf = pbData;
        bool new_owned = false;
        if (pbData) {
            if (!tt_mem_writable(pbData, cbSize)) return E_POINTER;
        } else {
            if (cbSize > 64u * 1024u * 1024u) return E_OUTOFMEMORY;
            new_buf = (BYTE *)tt_heap_alloc(cbSize, true);
            if (!new_buf) return E_OUTOFMEMORY;
            new_owned = true;
        }
        BYTE *old_owned_buf = nullptr;
        pthread_mutex_lock(&lock_);
        if (owned_ && data_) old_owned_buf = data_;
        size_ = cbSize;
        data_ = new_buf;
        owned_ = new_owned;
        actual_ = 0;
        pthread_mutex_unlock(&lock_);
        if (old_owned_buf) tt_heap_free(old_owned_buf);
        return S_OK;
    }
    HRESULT WINAPI GetInfo(DWORD *pdwLength, BYTE **ppbData, DWORD *pcbActualData) override
    {
        if (pdwLength && !tt_mem_writable(pdwLength, sizeof(*pdwLength))) return E_POINTER;
        if (ppbData && !tt_mem_writable(ppbData, sizeof(*ppbData))) return E_POINTER;
        if (pcbActualData && !tt_mem_writable(pcbActualData, sizeof(*pcbActualData))) return E_POINTER;
        DWORD sz = 0, act = 0;
        BYTE *d = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (!data_ && size_ == 0) return MS_E_NOTINIT_;
            sz = size_;
            d = data_;
            act = actual_;
        }
        if (ppbData) *ppbData = nullptr;
        if ((pdwLength && !tt_poke(pdwLength, sz)) ||
            (pcbActualData && !tt_poke(pcbActualData, act)) ||
            (ppbData && !tt_poke(ppbData, d)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetActual(DWORD cbDataValid) override
    {
        pthread_mutex_lock(&lock_);
        if (cbDataValid > size_) {
            pthread_mutex_unlock(&lock_);
            return E_INVALIDARG;
        }
        actual_ = cbDataValid;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetFormat(WAVEFORMATEX_DS *pWaveFormatCurrent) override
    {
        return locked_poke_field(lock_, fmt_, pWaveFormatCurrent);
    }
    HRESULT WINAPI SetFormat(const WAVEFORMATEX_DS *lpWaveFormat) override
    {
        WAVEFORMATEX_DS wf{};
        if (!lpWaveFormat || !tt_mem_readable(lpWaveFormat, sizeof(WAVEFORMATEX_DS)) ||
            !tt_peek_copy(&wf, lpWaveFormat, sizeof(wf)))
            return E_POINTER;
        if (wf.wFormatTag != 1) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        fmt_ = wf;
        return S_OK;
    }
};

/* A stream sample in its stream pin's update queue: IStreamSample::Update queues it, the pin's
 * Receive fills it (audio: bytes into its IAudioData, video: a frame into its surface). */
class AMStreamPin;
struct AMQueuedSample {
    AMStreamPin *qpin_;
    bool pending_ = false, continuous_ = false;
    HRESULT update_hr_ = S_OK;
    HANDLE ext_event_ = nullptr;
    void *apc_fn_ = nullptr;
    ULONG_PTR apc_data_ = 0;
    HANDLE apc_thread_ = nullptr;
    STREAM_TIME_ start_ = 0, end_ = 0;
    BYTE *buf_ = nullptr;   /* audio: the buffer being filled */
    DWORD len_ = 0, pos_ = 0;
    bool checked_out_ = false;
    bool mt_sent_ = false;
    bool preroll_ = false;
    explicit AMQueuedSample(AMStreamPin *p) : qpin_(p) {}
    /* no lock: the buffer Update fills (audio) */
    virtual HRESULT update_buffer(BYTE **buf, DWORD *len) { *buf = nullptr; *len = 0; return S_OK; }
    /* pin lock held */
    virtual void finished() {}
    virtual void pin_addref() {}
    virtual void pin_release() {}
    virtual void snapshot_rect(RECT &rc) const { rc = {}; }
    virtual HRESULT copy_frame(const BYTE *src, LONG stride, LONG w, LONG h, LONG bpp, const RECT &rc)
    {
        (void)src; (void)stride; (void)w; (void)h; (void)bpp; (void)rc;
        return E_NOTIMPL;
    }
protected:
    ~AMQueuedSample()
    {
        if (apc_thread_ && ds::w32.CloseHandle) {
            ds::w32.CloseHandle(apc_thread_);
            apc_thread_ = nullptr;
        }
    }
};

class AudioStreamSampleImpl final : public tt::Com<AudioStreamSampleImpl, IAudioStreamSample_>, public AMQueuedSample {
public:
    IMediaStream_ *stream_;
    IAudioData_ *audio_data_;

    AudioStreamSampleImpl(IMediaStream_ *s, AMStreamPin *pin, IAudioData_ *d) : AMQueuedSample(pin), stream_(s), audio_data_(d)
    {
        if (stream_) stream_->AddRef();
        if (audio_data_) audio_data_->AddRef();
    }
    ~AudioStreamSampleImpl();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IStreamSample_ || g == IID_IAudioStreamSample_) {
            AddRef();
            *out = static_cast<IAudioStreamSample_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetMediaStream(IMediaStream_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = stream_;
        if (stream_) stream_->AddRef();
        return stream_ ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetSampleTimes(STREAM_TIME_ *st, STREAM_TIME_ *en, STREAM_TIME_ *cur) override;
    HRESULT WINAPI SetSampleTimes(const STREAM_TIME_ *st, const STREAM_TIME_ *en) override;
    HRESULT WINAPI Update(DWORD flags, HANDLE hEvent, void *apc, DWORD) override;
    HRESULT WINAPI CompletionStatus(DWORD flags, DWORD ms) override;
    HRESULT WINAPI GetAudioData(IAudioData_ **ppAudio) override
    {
        if (!ppAudio || !tt_mem_writable(ppAudio, sizeof(*ppAudio))) return E_POINTER;
        *ppAudio = audio_data_;
        if (audio_data_) audio_data_->AddRef();
        return audio_data_ ? S_OK : E_FAIL;
    }
    HRESULT update_buffer(BYTE **buf, DWORD *len) override { return audio_data_->GetInfo(len, buf, nullptr); }
    void finished() override
    {
        HRESULT hr = audio_data_->SetActual(pos_);
        if (hr < 0) update_hr_ = hr;
    }
};

class AMAudioStreamImpl;
class AMAudioStreamAMS final : public IAMMediaStream_ {
public:
    AMAudioStreamImpl *owner_;
    explicit AMAudioStreamAMS(AMAudioStreamImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMultiMediaStream(IMultiMediaStream_ **pp) override;
    HRESULT WINAPI GetInformation(GUID *pPurposeId, STREAM_TYPE_ *pType) override;
    HRESULT WINAPI SetSameFormat(IMediaStream_ *s, DWORD f) override;
    HRESULT WINAPI AllocateSample(DWORD f, IStreamSample_ **pp) override;
    HRESULT WINAPI CreateSharedSample(IStreamSample_ *e, DWORD f, IStreamSample_ **pp) override;
    HRESULT WINAPI SendEndOfStream(DWORD f) override;
    HRESULT WINAPI Initialize(tt::IUnknown *src, DWORD f, const GUID &purpose, STREAM_TYPE_ type) override;
    HRESULT WINAPI SetState(FILTER_STATE st) override;
    HRESULT WINAPI JoinAMMultiMediaStream(IAMMultiMediaStream_ *mm) override;
    HRESULT WINAPI JoinFilter(IMediaStreamFilter_ *flt) override;
    HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *fg) override;
};

/* Shared IPin + IMemInputPin tear-off for AMAudioStreamImpl and AMDirectDrawStreamImpl */
class AMStreamPin;
class AMStreamEnumMT final : public tt::Com<AMStreamEnumMT, IEnumMediaTypes_> {
public:
    AMStreamPin *pin_;
    ULONG idx_;
    AMStreamEnumMT(AMStreamPin *p, ULONG i = 0);
    ~AMStreamEnumMT();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IEnumMediaTypes) { AddRef(); *out = static_cast<IEnumMediaTypes_ *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, AM_MEDIA_TYPE **out, ULONG *got) override;
    HRESULT WINAPI Skip(ULONG n) override
    {
        ULONG rem = (pin_ && idx_ == 0) ? 1u : 0u;
        if (n > rem) { idx_ = 1; return S_FALSE; }
        idx_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumMediaTypes_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = new (std::nothrow) AMStreamEnumMT(pin_, idx_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

class AMStreamMemInput final : public IMemInputPin_ {
public:
    AMStreamPin *pin_;
    explicit AMStreamMemInput(AMStreamPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAllocator(IMemAllocator_ **out) override;
    HRESULT WINAPI NotifyAllocator(IMemAllocator_ *a, BOOL) override;
    HRESULT WINAPI GetAllocatorRequirements(ALLOCATOR_PROPERTIES *p) override;
    HRESULT WINAPI Receive(IMediaSample_ *s) override;
    HRESULT WINAPI ReceiveMultiple(IMediaSample_ **s, LONG n, LONG *done) override
    {
        if (done) { if (!tt_mem_writable(done, sizeof(*done))) return E_POINTER; *done = 0; }
        size_t bytes = 0;
        if (n > 0 && (!s || __builtin_mul_overflow((size_t)n, sizeof(*s), &bytes) || !tt_mem_readable(s, bytes)))
            return E_POINTER;
        HRESULT hr = S_OK;
        LONG i = 0;
        for (; i < n && hr == S_OK; i++) hr = Receive(s[i]);
        if (done) *done = i;
        return hr;
    }
    HRESULT WINAPI ReceiveCanBlock() override { return S_OK; }
};

class AMStreamPin final : public IPin_ {
public:
    tt::IUnknown *owner_;
    pthread_mutex_t *lock_;
    IMediaStreamFilter_ **flt_;
    GUID major_;
    PIN_DIRECTION dir_ = PINDIR_INPUT;
    WCHAR name_[64] = {};
    std::shared_ptr<IPin_> peer_;
    std::shared_ptr<IMemAllocator_> alloc_;
    IMemAllocator_ *stream_alloc_ = nullptr;
    std::shared_ptr<AM_MEDIA_TYPE> mt_;
    WAVEFORMATEX_DS *audio_fmt_ = nullptr;
    bool *audio_has_fmt_ = nullptr;
    bool has_ddraw_ = false;
    bool using_stream_alloc_ = false;
    bool has_pf_constraint_ = false;
    bool has_dim_constraint_ = false;
    GUID pf_constraint_sub_ = GUID_NULL_;
    LONG dim_constraint_w_ = 0, dim_constraint_h_ = 0;
    LONG pref_w_ = 100, pref_h_ = 100;
    STREAM_TIME_ *frame_time_ = nullptr;
    AMStreamMemInput mem_in_{ this };
    /* the sample path, under *lock_: Update queues stream samples, Receive fills them */
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    FILTER_STATE state_ = State_Stopped;
    bool eos_ = false, eos_notified_ = false, flushing_ = false;
    REFERENCE_TIME seg_start_ = 0;
    std::vector<AMQueuedSample *> updates_;   /* not referenced: a released sample unqueues itself */
    struct Recv { IMediaSample_ *s; const BYTE *p; DWORD len, pos; REFERENCE_TIME start; };
    std::deque<Recv> recvs_;                  /* audio: received data no sample has taken yet */

    AMStreamPin(tt::IUnknown *o, pthread_mutex_t *lk, IMediaStreamFilter_ **flt, const GUID &major, const WCHAR *nm,
                WAVEFORMATEX_DS *afmt = nullptr, IMemAllocator_ *salloc = nullptr, bool *ahas_fmt = nullptr, STREAM_TIME_ *ft = nullptr)
        : owner_(o), lock_(lk), flt_(flt), major_(major), stream_alloc_(salloc), audio_fmt_(afmt), audio_has_fmt_(ahas_fmt), frame_time_(ft) { ds::wcopy(name_, 64, nm); }
    HRESULT get_backing_alloc(IMemAllocator_ **out)
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        std::shared_ptr<IMemAllocator_> a;
        pthread_mutex_lock(lock_);
        a = alloc_;
        pthread_mutex_unlock(lock_);
        if (!a) {
            IMemAllocator_ *raw = nullptr;
            HRESULT hr = ds::create_mem_allocator(&raw);
            if (hr < 0 || !raw) return hr < 0 ? hr : E_OUTOFMEMORY;
            std::shared_ptr<IMemAllocator_> created = make_com_shared(raw, false);
            pthread_mutex_lock(lock_);
            if (!alloc_) alloc_ = created;
            a = alloc_;
            pthread_mutex_unlock(lock_);
        }
        *out = a.get();
        if (a) a->AddRef();
        return S_OK;
    }
    ~AMStreamPin()
    {
        for (auto &r : recvs_) r.s->Release();
        peer_.reset();
        alloc_.reset();
        mt_.reset();
        pthread_cond_destroy(&cv_);
    }
    bool is_audio() const { return major_ == MEDIATYPE_Audio; }
    /* the filter, referenced (nullptr: not in one) */
    IMediaStreamFilter_ *filter() { return flt_ ? ds::weak_addref(lock_, flt_, flt_) : nullptr; }
    /* lock_ held */
    void complete_locked(AMQueuedSample *s, HRESULT hr)
    {
        updates_.erase(std::remove(updates_.begin(), updates_.end(), s), updates_.end());
        s->pending_ = false;
        s->update_hr_ = hr;
        s->finished();
        if (s->ext_event_ && ds::w32.SetEvent) ds::w32.SetEvent(s->ext_event_);
        if (s->apc_fn_ && s->apc_thread_) {
            void *fn = s->apc_fn_;
            ULONG_PTR data = s->apc_data_;
            HANDLE th = s->apc_thread_;
            s->apc_fn_ = nullptr;
            s->apc_data_ = 0;
            s->apc_thread_ = nullptr;
            typedef DWORD (WINAPI *quapc_t)(void *, HANDLE, ULONG_PTR);
            auto quapc = (quapc_t)tt_builtin_lookup("kernel32", "QueueUserAPC");
            if (quapc) quapc(fn, th, data);
            if (ds::w32.CloseHandle) ds::w32.CloseHandle(th);
        }
        pthread_cond_broadcast(&cv_);
    }
    REFERENCE_TIME audio_time_locked(const Recv &r) const
    {
        if (!mt_) return r.start;
        const WAVEFORMATEX_DS *f = (const WAVEFORMATEX_DS *)mt_->pbFormat;
        if (!f || mt_->cbFormat < sizeof(*f) || !f->nAvgBytesPerSec) return r.start;
        return r.start + (REFERENCE_TIME)(((uint64_t)r.pos * 10000000u + f->nAvgBytesPerSec / 2) / f->nAvgBytesPerSec);
    }
    /* lock_ held: copies received audio into the queued samples; `rel` gets the used-up media samples */
    void process_audio_locked(std::vector<IMediaSample_ *> &rel)
    {
        BYTE bounce[4096];
        while (!updates_.empty() && !recvs_.empty()) {
            AMQueuedSample *s = updates_.front();
            Recv &r = recvs_.front();
            DWORD n = std::min(r.len - r.pos, s->len_ - s->pos_);
            bool src_ok = true, dst_ok = true;
            DWORD done = 0;
            while (done < n) {
                DWORD k = std::min<DWORD>(n - done, (DWORD)sizeof(bounce));
                if (!tt_peek_copy(bounce, r.p + r.pos + done, k)) { src_ok = false; break; }
                if (!tt_poke_copy(s->buf_ + s->pos_ + done, bounce, k)) { dst_ok = false; break; }
                done += k;
            }
            if (!src_ok) {
                rel.push_back(r.s);
                recvs_.pop_front();
                continue;
            }
            if (!dst_ok) {
                complete_locked(s, E_POINTER);
                continue;
            }
            if (!s->pos_) s->start_ = audio_time_locked(r);
            r.pos += n;
            s->pos_ += n;
            s->end_ = audio_time_locked(r);
            if (s->pos_ == s->len_) complete_locked(s, S_OK);
            if (r.pos == r.len) {
                rel.push_back(r.s);
                recvs_.pop_front();
            }
        }
        while (eos_ && !updates_.empty()) {
            AMQueuedSample *s = updates_.front();
            complete_locked(s, s->pos_ ? S_OK : MS_S_ENDOFSTREAM_);
        }
    }
    void flush_recvs_locked(std::vector<IMediaSample_ *> &rel)
    {
        for (auto &r : recvs_) rel.push_back(r.s);
        recvs_.clear();
    }
    static void release_all(std::vector<IMediaSample_ *> &rel) { for (auto *m : rel) m->Release(); }
    HRESULT update(AMQueuedSample *s, DWORD flags, HANDLE ev, void *apc, DWORD apc_data = 0)
    {
        BYTE *buf = nullptr;
        DWORD len = 0;
        HRESULT hr = s->update_buffer(&buf, &len);   /* first: MS_E_NOTINIT wins over bad arguments */
        if (hr < 0) return hr;
        if (ev && apc) return E_INVALIDARG;
        HANDLE apc_th = nullptr;
        if (apc) {
            typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
            auto open_th = (ot_t)tt_builtin_lookup("kernel32", "OpenThread");
            if (!open_th || !ds::w32.GetCurrentThreadId) return E_FAIL;
            apc_th = open_th(0x0010u /* THREAD_SET_CONTEXT */, FALSE, ds::w32.GetCurrentThreadId());
            if (!apc_th) return E_FAIL;
        }
        std::vector<IMediaSample_ *> rel;
        pthread_mutex_lock(lock_);
        if (state_ != State_Running) {
            hr = MS_E_NOTRUNNING_;
        } else if (!peer_ || (eos_ && !is_audio())) {
            hr = s->update_hr_ = MS_S_ENDOFSTREAM_;
        } else if (s->pending_) {
            hr = MS_E_BUSY_;
        } else {
            if (s->apc_thread_ && ds::w32.CloseHandle) ds::w32.CloseHandle(s->apc_thread_);
            s->buf_ = buf;
            s->len_ = len;
            s->pos_ = 0;
            s->continuous_ = (flags & 3u) == 3u;   /* SSUPDATE_ASYNC | SSUPDATE_CONTINUOUS */
            s->pending_ = true;
            s->update_hr_ = MS_S_NOUPDATE_;
            s->ext_event_ = ev;
            s->apc_fn_ = apc;
            s->apc_data_ = (ULONG_PTR)apc_data;
            s->apc_thread_ = apc_th;
            apc_th = nullptr;
            updates_.push_back(s);
            pthread_cond_broadcast(&cv_);
            if (is_audio()) process_audio_locked(rel);
            if (s->pending_ && ((flags & 1u /* SSUPDATE_ASYNC */) || ev || apc)) {
                hr = MS_S_PENDING_;
            } else {
                while (s->pending_ && !tt_process_only_exiter()) pthread_cond_wait(&cv_, lock_);
                hr = s->pending_ ? MS_S_NOUPDATE_ : s->update_hr_;
            }
        }
        pthread_mutex_unlock(lock_);
        if (apc_th && ds::w32.CloseHandle) ds::w32.CloseHandle(apc_th);
        release_all(rel);
        return hr;
    }
    HRESULT completion_status(AMQueuedSample *s, DWORD flags, DWORD ms)
    {
        pthread_mutex_lock(lock_);
        if (s->pending_) {
            if (flags & 4u /* COMPSTAT_ABORT */) {
                complete_locked(s, MS_S_NOUPDATE_);
            } else if (flags & 1u /* COMPSTAT_NOUPDATEOK */) {
                if (!s->checked_out_)
                    complete_locked(s, s->continuous_ ? s->update_hr_ : (s->mt_sent_ ? S_OK : MS_S_NOUPDATE_));
            } else if (flags & 2u /* COMPSTAT_WAIT */) {
                s->continuous_ = false;
                REFERENCE_TIME start = ds::now_100ns();
                while (s->pending_ && !tt_process_only_exiter()) {
                    if (ms == 0xFFFFFFFFu) { pthread_cond_wait(&cv_, lock_); continue; }
                    REFERENCE_TIME spent = (ds::now_100ns() - start) / 10000;
                    if (spent >= (REFERENCE_TIME)ms) break;
                    ds::cond_wait_ms(&cv_, lock_, (DWORD)(ms - spent));
                }
            }
        }
        HRESULT hr = s->pending_ ? MS_S_PENDING_ : s->update_hr_;
        pthread_mutex_unlock(lock_);
        return hr;
    }
    /* a sample's last reference is gone */
    void forget(AMQueuedSample *s)
    {
        pthread_mutex_lock(lock_);
        updates_.erase(std::remove(updates_.begin(), updates_.end(), s), updates_.end());
        s->pending_ = false;
        pthread_mutex_unlock(lock_);
    }
    void set_state(FILTER_STATE st)
    {
        std::vector<IMediaSample_ *> rel;
        pthread_mutex_lock(lock_);
        if (st == State_Stopped) {
            flush_recvs_locked(rel);
            eos_notified_ = false;
        }
        if (state_ == State_Stopped) {
            eos_ = false;
            eos_notified_ = false;
        }
        state_ = st;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(lock_);
        release_all(rel);
    }
    HRESULT receive_audio(IMediaSample_ *ms);
    HRESULT receive_video(IMediaSample_ *ms);
    static ULONG video_bpp_bytes(const GUID &sub)
    {
        if (sub == MEDIASUBTYPE_RGB32) return 4;
        if (sub == MEDIASUBTYPE_RGB24) return 3;
        if (sub == MEDIASUBTYPE_RGB565 || sub == MEDIASUBTYPE_RGB555) return 2;
        return 1;
    }
    static bool video_sub_ok_connected(const GUID &sub)
    {
        return sub == MEDIASUBTYPE_RGB565 || sub == MEDIASUBTYPE_RGB555 ||
               sub == MEDIASUBTYPE_RGB24 || sub == MEDIASUBTYPE_RGB32;
    }
    HRESULT check_video_mt(const AM_MEDIA_TYPE *mt, bool for_connect) const
    {
        if (mt->majortype != MEDIATYPE_Video || mt->formattype != FORMAT_VideoInfo)
            return VFW_E_TYPE_NOT_ACCEPTED;
        if (!mt->pbFormat || mt->cbFormat < sizeof(VIDEOINFOHEADER_) || !tt_mem_readable(mt->pbFormat, sizeof(VIDEOINFOHEADER_)))
            return VFW_E_TYPE_NOT_ACCEPTED;
        const VIDEOINFOHEADER_ *vih = (const VIDEOINFOHEADER_ *)mt->pbFormat;
        if (!for_connect && vih->bmiHeader.biHeight < 0) return VFW_E_TYPE_NOT_ACCEPTED;
        LONG w = vih->bmiHeader.biWidth;
        LONG h = vih->bmiHeader.biHeight < 0 ? (vih->bmiHeader.biHeight == INT32_MIN ? 0 : -vih->bmiHeader.biHeight) : vih->bmiHeader.biHeight;
        pthread_mutex_lock(lock_);
        bool conn = (bool)peer_;
        bool has_dd = has_ddraw_;
        bool has_pf = has_pf_constraint_;
        GUID pf_sub = pf_constraint_sub_;
        bool has_dim = has_dim_constraint_;
        LONG dw = dim_constraint_w_, dh = dim_constraint_h_;
        pthread_mutex_unlock(lock_);
        if (has_dim && (w != dw || h != dh)) return VFW_E_TYPE_NOT_ACCEPTED;
        if (has_pf) {
            if (pf_sub == GUID_NULL_) return VFW_E_TYPE_NOT_ACCEPTED;
            return (mt->subtype == pf_sub) ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
        }
        if (has_dd)
            return (mt->subtype == MEDIASUBTYPE_RGB32) ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
        if (conn)
            return video_sub_ok_connected(mt->subtype) ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
        if (for_connect)
            return (mt->subtype == MEDIASUBTYPE_RGB8 || video_sub_ok_connected(mt->subtype)) ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
        return (mt->subtype == MEDIASUBTYPE_RGB8) ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
    }
    HRESULT build_preferred_mt(AM_MEDIA_TYPE *mt)
    {
        memset(mt, 0, sizeof(*mt));
        if (major_ == MEDIATYPE_Audio) {
            WAVEFORMATEX_DS wfx{};
            pthread_mutex_lock(lock_);
            if (audio_fmt_) wfx = *audio_fmt_;
            else { wfx.wFormatTag = 1; wfx.nChannels = 1; wfx.nSamplesPerSec = 11025; wfx.nAvgBytesPerSec = 22050; wfx.nBlockAlign = 2; wfx.wBitsPerSample = 16; }
            pthread_mutex_unlock(lock_);
            BYTE *fmt = (BYTE *)ds::co_alloc(sizeof(WAVEFORMATEX_DS));
            if (!fmt) return E_OUTOFMEMORY;
            memcpy(fmt, &wfx, sizeof(wfx));
            mt->majortype = MEDIATYPE_Audio;
            mt->subtype = GUID_NULL_;
            mt->bFixedSizeSamples = TRUE;
            mt->bTemporalCompression = FALSE;
            mt->lSampleSize = wfx.nBlockAlign ? wfx.nBlockAlign : 2;
            mt->formattype = kFORMAT_WaveFormatEx;
            mt->cbFormat = sizeof(WAVEFORMATEX_DS);
            mt->pbFormat = fmt;
            return S_OK;
        }
        pthread_mutex_lock(lock_);
        bool conn = (bool)peer_ && (bool)mt_;
        GUID sub = conn ? mt_->subtype : (has_ddraw_ ? MEDIASUBTYPE_RGB32 : MEDIASUBTYPE_RGB8);
        LONG pw = pref_w_ > 0 ? pref_w_ : 100;
        LONG ph = pref_h_ > 0 ? pref_h_ : 100;
        pthread_mutex_unlock(lock_);
        mt->majortype = MEDIATYPE_Video;
        mt->subtype = sub;
        mt->bFixedSizeSamples = TRUE;
        mt->bTemporalCompression = FALSE;
        mt->lSampleSize = (ULONG)((uint64_t)pw * (uint64_t)ph * video_bpp_bytes(sub));
        mt->formattype = GUID_NULL_;
        return S_OK;
    }
    bool connected() const
    {
        pthread_mutex_lock(lock_);
        bool c = (bool)peer_;
        pthread_mutex_unlock(lock_);
        return c;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI Connect(IPin_ *recv, const AM_MEDIA_TYPE *pmt) override
    {
        if (dir_ != PINDIR_OUTPUT) return E_UNEXPECTED;
        if (!recv || !tt_probe_com_slots(recv, { 4, 5 })) return E_POINTER;
        if (pmt && !tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
        pthread_mutex_lock(lock_);
        bool already = (bool)peer_;
        LONG pw = pref_w_ > 0 ? pref_w_ : 100;
        LONG ph = pref_h_ > 0 ? pref_h_ : 100;
        pthread_mutex_unlock(lock_);
        if (already) return VFW_E_ALREADY_CONNECTED;
        AM_MEDIA_TYPE mt{};
        if (pmt && pmt->majortype != GUID_NULL_) {
            HRESULT chr = safe_mt_copy(&mt, pmt);
            if (chr < 0) return chr;
        } else if (major_ == MEDIATYPE_Video) {
            if (pw <= 0 || ph <= 0 || (uint64_t)pw * (uint64_t)ph > (uint64_t)INT32_MAX / 4u)
                return E_OUTOFMEMORY;
            VIDEOINFOHEADER_ *vih = (VIDEOINFOHEADER_ *)ds::co_alloc(sizeof(VIDEOINFOHEADER_));
            if (!vih) return E_OUTOFMEMORY;
            memset(vih, 0, sizeof(*vih));
            vih->rcSource = { 0, 0, pw, ph };
            vih->rcTarget = { 0, 0, pw, ph };
            vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
            vih->bmiHeader.biWidth = pw;
            vih->bmiHeader.biHeight = ph;
            vih->bmiHeader.biPlanes = 1;
            vih->bmiHeader.biBitCount = 32;
            vih->bmiHeader.biSizeImage = (DWORD)((uint64_t)pw * (uint64_t)ph * 4u);
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = MEDIASUBTYPE_RGB32;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = vih->bmiHeader.biSizeImage;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = sizeof(VIDEOINFOHEADER_);
            mt.pbFormat = (BYTE *)vih;
        } else {
            HRESULT chr = build_preferred_mt(&mt);
            if (chr < 0) return chr;
        }
        HRESULT hr;
        { tt::AppCall app; hr = recv->ReceiveConnection(this, &mt); }
        if (hr < 0) {
            ds::mt_free(&mt);
            return hr;
        }
        IMemInputPin_ *mip = nullptr;
        HRESULT mhr;
        { tt::AppCall app; mhr = recv->QueryInterface(IID_IMemInputPin, (void **)&mip); }
        if (mhr >= 0 && mip) {
            if (tt_probe_com_slots(mip, { 3, 4 })) {
                IMemAllocator_ *a = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = mip->GetAllocator(&a); }
                if (ghr < 0 || !a || !tt_probe_com_slots(a, { 3 })) {
                    if (ghr >= 0 && a) tt::com_release_safe(a);
                    a = nullptr;
                    ds::create_mem_allocator(&a);
                }
                if (a) {
                    ALLOCATOR_PROPERTIES req{ 1, (LONG)(mt.lSampleSize ? mt.lSampleSize : 4096), 1, 0 }, act{};
                    { tt::AppCall app; a->SetProperties(&req, &act); mip->NotifyAllocator(a, FALSE); }
                    tt::com_release_safe(a);
                }
            }
            tt::com_release_safe(mip);
        }
        auto *mt_box = new (std::nothrow) AM_MEDIA_TYPE(mt);
        if (!mt_box) {
            { tt::AppCall app; recv->Disconnect(); }
            safe_mt_free(&mt);
            return E_OUTOFMEMORY;
        }
        std::shared_ptr<AM_MEDIA_TYPE> next_mt(mt_box, [](AM_MEDIA_TYPE *x) {
            if (x) { safe_mt_free(x); delete x; }
        });
        std::shared_ptr<IPin_> next_peer = make_com_shared(recv);
        std::shared_ptr<AM_MEDIA_TYPE> old_mt;
        pthread_mutex_lock(lock_);
        if (peer_) {
            pthread_mutex_unlock(lock_);
            { tt::AppCall app; recv->Disconnect(); }
            return VFW_E_ALREADY_CONNECTED;
        }
        peer_.swap(next_peer);
        old_mt.swap(mt_);
        mt_.swap(next_mt);
        pthread_mutex_unlock(lock_);
        return S_OK;
    }
    HRESULT WINAPI ReceiveConnection(IPin_ *conn, const AM_MEDIA_TYPE *mt) override
    {
        if (!conn || !mt || !tt_probe_com_slots(conn, { 5 }) || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        if (dir_ != PINDIR_INPUT) return E_UNEXPECTED;
        if (major_ == MEDIATYPE_Video) {
            if (check_video_mt(mt, true) != S_OK) return VFW_E_TYPE_NOT_ACCEPTED;
        } else if (major_ == MEDIATYPE_Audio) {
            if (mt->majortype != MEDIATYPE_Audio || mt->formattype != kFORMAT_WaveFormatEx ||
                !mt->pbFormat || mt->cbFormat < sizeof(WAVEFORMATEX_DS) ||
                !tt_mem_readable(mt->pbFormat, sizeof(WAVEFORMATEX_DS)))
                return VFW_E_TYPE_NOT_ACCEPTED;
            WAVEFORMATEX_DS wfx{};
            if (!tt_peek_copy(&wfx, mt->pbFormat, sizeof(wfx))) return VFW_E_TYPE_NOT_ACCEPTED;
            if (wfx.wFormatTag != 1 || wfx.nChannels == 0 || wfx.nSamplesPerSec == 0 ||
                (wfx.wBitsPerSample != 8 && wfx.wBitsPerSample != 16))
                return E_INVALIDARG;
            pthread_mutex_lock(lock_);
            bool mismatch = audio_has_fmt_ && *audio_has_fmt_ && audio_fmt_ &&
                (wfx.wFormatTag != audio_fmt_->wFormatTag ||
                 wfx.nChannels != audio_fmt_->nChannels ||
                 wfx.nSamplesPerSec != audio_fmt_->nSamplesPerSec ||
                 wfx.nAvgBytesPerSec != audio_fmt_->nAvgBytesPerSec ||
                 wfx.nBlockAlign != audio_fmt_->nBlockAlign ||
                 wfx.wBitsPerSample != audio_fmt_->wBitsPerSample ||
                 wfx.cbSize != audio_fmt_->cbSize);
            pthread_mutex_unlock(lock_);
            if (mismatch) return E_INVALIDARG;
        } else if (mt->majortype != major_) {
            return VFW_E_TYPE_NOT_ACCEPTED;
        }
        HRESULT chr = S_OK;
        std::shared_ptr<AM_MEDIA_TYPE> next_mt = make_mt_shared(mt, &chr);
        if (chr < 0 || !next_mt) return chr < 0 ? chr : E_OUTOFMEMORY;
        LONG new_w = 0, new_h = 0;
        bool bottom_up_video = false;
        STREAM_TIME_ new_ft = 0;
        bool has_new_ft = false;
        if (major_ == MEDIATYPE_Video && next_mt->formattype == FORMAT_VideoInfo &&
            next_mt->pbFormat && next_mt->cbFormat >= sizeof(VIDEOINFOHEADER_)) {
            const VIDEOINFOHEADER_ *vih = (const VIDEOINFOHEADER_ *)next_mt->pbFormat;
            if (vih->bmiHeader.biWidth > 0 && vih->bmiHeader.biHeight != 0 && vih->bmiHeader.biHeight != INT32_MIN) {
                new_w = vih->bmiHeader.biWidth;
                new_h = vih->bmiHeader.biHeight < 0 ? -vih->bmiHeader.biHeight : vih->bmiHeader.biHeight;
            }
            bottom_up_video = vih->bmiHeader.biHeight > 0;
            new_ft = vih->AvgTimePerFrame;
            has_new_ft = true;
        }
        if (bottom_up_video) {
            if (!tt_probe_com_slots(conn, { 11 })) return E_POINTER;
            HRESULT qhr = S_FALSE;
            { tt::AppCall ac; qhr = conn->QueryAccept(next_mt.get()); }
            if (qhr != S_OK) return VFW_E_TYPE_NOT_ACCEPTED;
        }
        std::shared_ptr<IPin_> next_peer = make_com_shared(conn);
        std::shared_ptr<AM_MEDIA_TYPE> old_mt;
        pthread_mutex_lock(lock_);
        if (peer_) {
            pthread_mutex_unlock(lock_);
            return VFW_E_ALREADY_CONNECTED;
        }
        peer_.swap(next_peer);
        old_mt.swap(mt_);
        mt_.swap(next_mt);
        if (major_ == MEDIATYPE_Audio && audio_fmt_ && mt_->pbFormat && mt_->cbFormat >= sizeof(WAVEFORMATEX_DS)) {
            *audio_fmt_ = *(const WAVEFORMATEX_DS *)mt_->pbFormat;
        }
        if (new_w > 0 && new_h > 0) { pref_w_ = new_w; pref_h_ = new_h; }
        if (has_new_ft && frame_time_) *frame_time_ = new_ft;
        pthread_mutex_unlock(lock_);
        return S_OK;
    }
    HRESULT WINAPI Disconnect() override
    {
        std::shared_ptr<IPin_> old_peer;
        std::shared_ptr<AM_MEDIA_TYPE> old_mt;
        pthread_mutex_lock(lock_);
        old_peer.swap(peer_);
        old_mt.swap(mt_);
        using_stream_alloc_ = false;
        if (audio_has_fmt_) *audio_has_fmt_ = false;
        pthread_mutex_unlock(lock_);
        old_mt.reset();
        if (!old_peer) return S_FALSE;
        old_peer.reset();
        return S_OK;
    }
    HRESULT WINAPI ConnectedTo(IPin_ **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        std::shared_ptr<IPin_> peer;
        pthread_mutex_lock(lock_);
        peer = peer_;
        pthread_mutex_unlock(lock_);
        *p = peer.get();
        if (peer) peer->AddRef();
        return peer ? S_OK : VFW_E_NOT_CONNECTED;
    }
    HRESULT WINAPI ConnectionMediaType(AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        memset(mt, 0, sizeof(*mt));
        std::shared_ptr<AM_MEDIA_TYPE> snap;
        {
            tt::ScopedLock l(*lock_);
            if (!peer_ || !mt_) return VFW_E_NOT_CONNECTED;
            snap = mt_;
        }
        AM_MEDIA_TYPE tmp{};
        HRESULT hr = safe_mt_copy(&tmp, snap.get());
        if (hr < 0) return hr;
        if (!tt_poke_copy(mt, &tmp, sizeof(tmp))) {
            safe_mt_free(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI QueryPinInfo(PIN_INFO *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        IBaseFilter_ *f = filter();
        PIN_DIRECTION d = tt::locked_copy(*lock_, dir_);
        info->pFilter = f;
        info->dir = d;
        ds::wcopy(info->achName, 128, name_);
        return S_OK;
    }
    HRESULT WINAPI QueryDirection(PIN_DIRECTION *d) override
    {
        return locked_poke_field(*lock_, dir_, d);
    }
    HRESULT WINAPI QueryId(WCHAR **id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        *id = ds::co_wcsdup(name_);
        return *id ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI QueryAccept(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        if (major_ == MEDIATYPE_Audio) return E_NOTIMPL;
        if (major_ == MEDIATYPE_Video) return check_video_mt(mt, false);
        return (mt->majortype == major_) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = new (std::nothrow) AMStreamEnumMT(this);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI QueryInternalConnections(IPin_ **, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI EndOfStream() override
    {
        std::vector<IMediaSample_ *> rel;
        pthread_mutex_lock(lock_);
        if (eos_ || flushing_) {
            pthread_mutex_unlock(lock_);
            return E_FAIL;
        }
        eos_ = true;
        bool notify_filter = (state_ != State_Stopped);
        if (notify_filter) eos_notified_ = true;
        if (is_audio()) {
            process_audio_locked(rel);
        } else {
            while (!updates_.empty()) complete_locked(updates_.front(), MS_S_ENDOFSTREAM_);
        }
        pthread_mutex_unlock(lock_);
        release_all(rel);
        /* outside lock_: the filter takes its lock and then the streams' (SetState) */
        if (notify_filter) {
            if (IMediaStreamFilter_ *f = filter()) {
                f->EndOfStream();
                f->Release();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI BeginFlush() override
    {
        std::vector<IMediaSample_ *> rel;
        pthread_mutex_lock(lock_);
        bool cancel_eos = eos_notified_;
        flushing_ = true;
        eos_ = false;
        eos_notified_ = false;
        flush_recvs_locked(rel);
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(lock_);
        release_all(rel);
        if (IMediaStreamFilter_ *f = filter()) {
            f->Flush(cancel_eos);
            f->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI EndFlush() override
    {
        pthread_mutex_lock(lock_);
        flushing_ = false;
        pthread_mutex_unlock(lock_);
        return S_OK;
    }
    HRESULT WINAPI NewSegment(REFERENCE_TIME start, REFERENCE_TIME, double) override
    {
        pthread_mutex_lock(lock_);
        seg_start_ = start;
        pthread_mutex_unlock(lock_);
        return S_OK;
    }
};

HRESULT AMStreamPin::receive_audio(IMediaSample_ *ms)
{
    if (!ms || !tt_probe_com_slots(ms, { 3, 4, 5, 11 })) return E_POINTER;
    BYTE *p = nullptr;
    HRESULT hr = E_FAIL;
    REFERENCE_TIME st = 0, en = 0;
    LONG len = 0, size = 0;
    {
        tt::AppCall ac;
        hr = ms->GetPointer(&p);
        if (hr < 0) return hr;
        ms->GetTime(&st, &en);
        len = ms->GetActualDataLength();
        size = ms->GetSize();
    }
    if (len > size) len = size;
    if (len > 0 && (!p || !tt_mem_readable(p, (size_t)len))) return E_POINTER;
    bool queue = len > 0 && p;
    if (queue && !tt::com_addref_safe(ms)) return E_POINTER;
    std::vector<IMediaSample_ *> rel;
    {
        tt::ScopedLock l(*lock_);
        if (state_ == State_Stopped) hr = VFW_E_WRONG_STATE;
        else if (flushing_) hr = S_FALSE;
        if (hr == S_OK && queue) {
            recvs_.push_back({ ms, p, (DWORD)len, 0, st + seg_start_ });
            queue = false;
            process_audio_locked(rel);
        }
    }
    if (queue) rel.push_back(ms);
    release_all(rel);
    return hr;
}

/* Live-set helpers to detect DDAllocatorSample in AMStreamPin::receive_video without calling guest QI */
class DDAllocatorSample;
static DDAllocatorSample *acquire_own_ddas(IMediaSample_ *ms);
static void ddas_mark_received(DDAllocatorSample *ddas);
static void ddas_release(DDAllocatorSample *ddas);

HRESULT AMStreamPin::receive_video(IMediaSample_ *ms)
{
    REFERENCE_TIME st = 0, en = 0;
    HRESULT thr = ms->GetTime(&st, &en);
    if (DDAllocatorSample *ddas = acquire_own_ddas(ms)) {
        pthread_mutex_lock(lock_);
        bool stopped = state_ == State_Stopped;
        bool flushing = flushing_;
        pthread_mutex_unlock(lock_);
        if (stopped) { ddas_release(ddas); return S_OK; }
        if (flushing) { ddas_release(ddas); return S_FALSE; }
        IMediaStreamFilter_ *f = filter();
        tt::CallRefs vrefs;
        if (f) vrefs.hold(f, [](void *x) { tt::com_release_safe(static_cast<IMediaStreamFilter_ *>(x)); });
        if (f && thr >= 0) {
            REFERENCE_TIME now = 0;
            if (f->GetCurrentStreamTime(&now) == S_OK && st - now >= 10000)
                f->WaitUntil(st);
        }
        ddas_mark_received(ddas);
        ddas_release(ddas);
        if (f && thr >= 0) {
            std::shared_ptr<IPin_> peer_snap;
            pthread_mutex_lock(lock_);
            peer_snap = peer_;
            pthread_mutex_unlock(lock_);
            REFERENCE_TIME now = 0;
            if (peer_snap && f->GetCurrentStreamTime(&now) == S_OK) {
                IQualityControl_ *qc = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                { tt::AppCall ac; qhr = peer_snap->QueryInterface(IID_IQualityControl, (void **)&qc); }
                if (qhr >= 0 && qc) {
                    vrefs.hold(qc, [](void *x) { tt::com_release_safe(static_cast<IQualityControl_ *>(x)); });
                    if (tt_probe_com_slots(qc, { 3 })) {
                        Quality_ q{};
                        q.Type = 0;
                        q.Proportion = 1000;
                        q.Late = now - st;
                        q.TimeStamp = st;
                        { tt::AppCall ac; qc->Notify(static_cast<IBaseFilter_ *>(f), q); }
                    }
                    vrefs.undo(qc);
                }
            }
        }
        return S_OK;
    }
    BYTE *p = nullptr;
    if (ms->GetPointer(&p) < 0 || !p) return E_POINTER;
    LONG avail = ms->GetActualDataLength();
    LONG size = ms->GetSize();
    if (avail > size) avail = size;
    pthread_mutex_lock(lock_);
    bool stopped = state_ == State_Stopped;
    bool flushing = flushing_;
    pthread_mutex_unlock(lock_);
    if (stopped) return S_OK;
    if (flushing) return S_FALSE;
    IMediaStreamFilter_ *f = filter();
    tt::CallRefs frefs;
    if (f) frefs.hold(f, [](void *p) { tt::com_release_safe((IMediaStreamFilter_ *)p); });
    /* presented at its time on the filter's clock, as a renderer: outside lock_, the filter locks itself */
    if (f && thr >= 0) {
        REFERENCE_TIME now = 0;
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = f->GetCurrentStreamTime(&now); }
        if (chr == S_OK && st - now >= 10000) {
            tt::AppCall app;
            f->WaitUntil(st);
        }
    }
    HRESULT hr = S_OK;
    bool delivered = false;
    std::shared_ptr<IPin_> peer_snap;
    auto checkout_state_unwound = [](void *arg) {
        auto *qs = static_cast<AMQueuedSample *>(arg);
        if (!qs || !qs->qpin_) return;
        tt_mutex_lock_plain(qs->qpin_->lock_);
        qs->checked_out_ = false;
        if (qs->pending_) {
            auto &upd = qs->qpin_->updates_;
            upd.erase(std::remove(upd.begin(), upd.end(), qs), upd.end());
            qs->pending_ = false;
            qs->update_hr_ = E_FAIL;
        }
        pthread_cond_broadcast(&qs->qpin_->cv_);
        tt_mutex_unlock_plain(qs->qpin_->lock_);
    };
    auto checkout_complete_unwound = [](void *arg) {
        auto *qs = static_cast<AMQueuedSample *>(arg);
        if (!qs || !qs->qpin_) return;
        tt::ScopedLock l(*qs->qpin_->lock_);
        if (qs->pending_) qs->qpin_->complete_locked(qs, E_FAIL);
    };
    /* LIFO on SEH unwind: u_complete (off tt_nosuspend) -> u_state -> frefs (pin_release off tt_nosuspend).
     * On TerminateThread: only u_state (at_end=true, pure lock+state+broadcast, zero guest/Win32 calls) runs. */
    tt::UnwindUndo u_state(nullptr, checkout_state_unwound, true);
    tt::UnwindUndo u_complete(nullptr, checkout_complete_unwound, false);
    pthread_mutex_lock(lock_);
    const BITMAPINFOHEADER_ *bih = mt_ ? ds::mt_bih(mt_.get()) : nullptr;
    LONG w = bih ? bih->biWidth : 0, h = bih ? bih->biHeight : 0, bpp = bih ? bih->biBitCount : 0;
    bool top_down = h < 0;
    if (h < 0) h = h == INT32_MIN ? 0 : -h;
    uint64_t stride64 = 0;
    int64_t stride = (w > 0 && bpp > 0 && tt_dib_stride((uint64_t)w, (uint32_t)bpp, &stride64) && stride64 <= INT64_MAX)
                         ? (int64_t)stride64 : 0;
    if (avail <= 0) h = 0;
    else if (stride > 0 && (uint64_t)h > (uint64_t)avail / (uint64_t)stride)
        h = (LONG)((uint64_t)avail / (uint64_t)stride);   /* never read past the buffer */
    AMQueuedSample *release_s = nullptr;
    for (;;) {
        if (state_ == State_Stopped) { hr = S_OK; break; }
        if (flushing_ || tt_process_only_exiter()) { hr = S_FALSE; break; }
        AMQueuedSample *s = nullptr;
        for (auto *cand : updates_) {
            if (!cand->checked_out_) { s = cand; break; }
        }
        if (!s) { pthread_cond_wait(&cv_, lock_); continue; }
        RECT rc{};
        s->snapshot_rect(rc);
        s->checked_out_ = true;
        s->pin_addref();
        frefs.hold(s, [](void *p) { static_cast<AMQueuedSample *>(p)->pin_release(); });
        u_state.held(s);
        u_complete.held(s);
        pthread_mutex_unlock(lock_);
        HRESULT chr = S_OK;
        if (w > 0 && h > 0 && stride > 0) {
            const BYTE *src = top_down ? p : p + (h - 1) * stride;
            chr = s->copy_frame(src, (LONG)(top_down ? stride : -stride), w, h, bpp, rc);
        }
        pthread_mutex_lock(lock_);
        s->checked_out_ = false;
        u_complete.end();
        u_state.end();
        frefs.give(s);
        release_s = s;
        if (s->pending_) {
            if (chr >= 0) {
                s->start_ = st + seg_start_;
                s->end_ = en + seg_start_;
                delivered = true;
                peer_snap = peer_;
            }
            if (s->continuous_ && chr >= 0) {
                updates_.erase(std::remove(updates_.begin(), updates_.end(), s), updates_.end());
                updates_.push_back(s);
                s->update_hr_ = chr;
                pthread_cond_broadcast(&cv_);
            } else {
                complete_locked(s, chr);
            }
        } else {
            pthread_cond_broadcast(&cv_);
        }
        break;
    }
    pthread_mutex_unlock(lock_);
    if (release_s) release_s->pin_release();
    if (delivered && f && thr >= 0 && peer_snap) {
        REFERENCE_TIME now = 0;
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = f->GetCurrentStreamTime(&now); }
        if (chr == S_OK && tt_probe_com_iface(peer_snap.get(), 3, true)) {
            IQualityControl_ *qc = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = peer_snap->QueryInterface(IID_IQualityControl, (void **)&qc); }
            if (qhr >= 0 && qc) {
                tt::CallRefs qrefs;
                qrefs.hold(qc, [](void *p) { tt::com_release_safe((IQualityControl_ *)p); });
                if (tt_probe_com_slots(qc, { 3 })) {
                    Quality_ q{};
                    q.Type = 0; /* Famine */
                    q.Proportion = 1000;
                    q.Late = now - st;
                    q.TimeStamp = st;
                    tt::AppCall ac;
                    qc->Notify(static_cast<IBaseFilter_ *>(f), q);
                }
            }
        }
    }
    return hr;
}

AMStreamEnumMT::AMStreamEnumMT(AMStreamPin *p, ULONG i) : pin_(p), idx_(i) { if (pin_) pin_->AddRef(); }
AMStreamEnumMT::~AMStreamEnumMT() { if (pin_) pin_->Release(); }
HRESULT WINAPI AMStreamEnumMT::Next(ULONG n, AM_MEDIA_TYPE **out, ULONG *got)
{
    if (got) {
        if (!tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        *got = 0;
    }
    if (!out) return E_POINTER;
    if (n > 1 && !got) return E_POINTER;
    if (n == 0) return S_OK;
    if (n > SIZE_MAX / sizeof(*out) || !tt_mem_writable(out, (size_t)n * sizeof(*out))) return E_POINTER;
    if (idx_ > 0 || !pin_) return S_FALSE;
    AM_MEDIA_TYPE tmp{};
    HRESULT hr = pin_->build_preferred_mt(&tmp);
    if (hr < 0) return hr;
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)ds::co_alloc(sizeof(AM_MEDIA_TYPE));
    if (!mt) { ds::mt_free(&tmp); return E_OUTOFMEMORY; }
    *mt = tmp;
    out[0] = mt;
    idx_ = 1;
    if (got) *got = 1;
    return n == 1 ? S_OK : S_FALSE;
}

HRESULT WINAPI AMStreamMemInput::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI AMStreamMemInput::AddRef() { return pin_->AddRef(); }
ULONG WINAPI AMStreamMemInput::Release() { return pin_->Release(); }
HRESULT WINAPI AMStreamMemInput::Receive(IMediaSample_ *s)
{
    if (!s || !tt_probe_com_slots(s, { 3, 4, 5, 11 })) return E_POINTER;
    return pin_->is_audio() ? pin_->receive_audio(s) : pin_->receive_video(s);
}
HRESULT WINAPI AMStreamMemInput::GetAllocator(IMemAllocator_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (pin_->stream_alloc_) {
        pin_->stream_alloc_->AddRef();
        *out = pin_->stream_alloc_;
        return S_OK;
    }
    return pin_->get_backing_alloc(out);
}
HRESULT WINAPI AMStreamMemInput::NotifyAllocator(IMemAllocator_ *a, BOOL)
{
    if (!a || !tt_probe_com_iface(a, 3, true)) return E_POINTER;
    bool is_ours = (a == pin_->stream_alloc_);
    std::shared_ptr<IMemAllocator_> next = is_ours ? std::shared_ptr<IMemAllocator_>() : make_com_shared(a);
    std::shared_ptr<IMemAllocator_> old;
    pthread_mutex_lock(pin_->lock_);
    pin_->using_stream_alloc_ = is_ours;
    old.swap(pin_->alloc_);
    pin_->alloc_.swap(next);
    pthread_mutex_unlock(pin_->lock_);
    old.reset();
    return S_OK;
}
HRESULT WINAPI AMStreamMemInput::GetAllocatorRequirements(ALLOCATOR_PROPERTIES *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    return E_NOTIMPL;
}

AudioStreamSampleImpl::~AudioStreamSampleImpl()
{
    qpin_->forget(this);
    if (audio_data_) audio_data_->Release();
    if (stream_) stream_->Release();
}
/* the sample times, and the stream time now (0: not running) */
[[gnu::noinline]] static WINAPI HRESULT am_sample_times(AMQueuedSample *q, STREAM_TIME_ *st, STREAM_TIME_ *en, STREAM_TIME_ *cur)
{
    if (st && !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
    if (en && !tt_mem_writable(en, sizeof(*en))) return E_POINTER;
    if (cur && !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
    if (cur) {
        if (IMediaStreamFilter_ *f = q->qpin_->filter()) {
            f->GetCurrentStreamTime(cur);
            f->Release();
        } else {
            *cur = 0;
        }
    }
    STREAM_TIME_ s_val, e_val;
    {
        tt::ScopedLock l(*q->qpin_->lock_);
        s_val = q->start_;
        e_val = q->end_;
    }
    if ((st && !tt_poke_copy(st, &s_val, sizeof(s_val))) ||
        (en && !tt_poke_copy(en, &e_val, sizeof(e_val))))
        return E_POINTER;
    return S_OK;
}
[[gnu::noinline]] static WINAPI HRESULT am_set_sample_times(AMQueuedSample *q, const STREAM_TIME_ *st, const STREAM_TIME_ *en)
{
    STREAM_TIME_ s_val = 0, e_val = 0;
    if (st && (!tt_mem_readable(st, sizeof(*st)) || !tt_peek_copy(&s_val, st, sizeof(s_val)))) return E_POINTER;
    if (en && (!tt_mem_readable(en, sizeof(*en)) || !tt_peek_copy(&e_val, en, sizeof(e_val)))) return E_POINTER;
    tt::ScopedLock l(*q->qpin_->lock_);
    if (st) q->start_ = s_val;
    if (en) q->end_ = e_val;
    return S_OK;
}
HRESULT WINAPI AudioStreamSampleImpl::GetSampleTimes(STREAM_TIME_ *st, STREAM_TIME_ *en, STREAM_TIME_ *cur) { return am_sample_times(this, st, en, cur); }
HRESULT WINAPI AudioStreamSampleImpl::SetSampleTimes(const STREAM_TIME_ *st, const STREAM_TIME_ *en) { return am_set_sample_times(this, st, en); }
HRESULT WINAPI AudioStreamSampleImpl::Update(DWORD flags, HANDLE ev, void *apc, DWORD apc_data) { return qpin_->update(this, flags, ev, apc, apc_data); }
HRESULT WINAPI AudioStreamSampleImpl::CompletionStatus(DWORD flags, DWORD ms) { return qpin_->completion_status(this, flags, ms); }

class AMAudioStreamImpl final : public tt::AggCom<AMAudioStreamImpl, IAudioMediaStream_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GUID purpose_ = MSPID_PrimaryAudio;
    STREAM_TYPE_ type_ = STREAMTYPE_READ_;
    IAMMultiMediaStream_ *parent_mm_ = nullptr; /* weak back-ref, as on Windows */
    IMediaStreamFilter_ *parent_flt_ = nullptr;
    IFilterGraph_ *parent_fg_ = nullptr;
    WAVEFORMATEX_DS fmt_{};
    bool has_fmt_ = false;
    AMAudioStreamAMS ams_{ this };
    AMStreamPin pin_{ static_cast<IAudioMediaStream_ *>(this), &lock_, &parent_flt_, MEDIATYPE_Audio, DSW("I{A35FF56B-9FDA-11D0-8FDF-00C04FD9189D}"), &fmt_, nullptr, &has_fmt_ };

    AMAudioStreamImpl()
    {
        fmt_.wFormatTag = 1;
        fmt_.nChannels = 1;
        fmt_.nSamplesPerSec = 11025;
        fmt_.wBitsPerSample = 16;
        fmt_.nBlockAlign = 2;
        fmt_.nAvgBytesPerSec = 22050;
    }
    ~AMAudioStreamImpl() { pin_.Disconnect(); pthread_mutex_destroy(&lock_); }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IAudioMediaStream_) {
            AddRef();
            *out = static_cast<IAudioMediaStream_ *>(this);
            return S_OK;
        }
        if (g == IID_IMediaStream_ || g == IID_IAMMediaStream_) {
            AddRef();
            *out = static_cast<IAMMediaStream_ *>(&ams_);
            return S_OK;
        }
        if (g == IID_IPin) {
            AddRef();
            *out = static_cast<IPin_ *>(&pin_);
            return S_OK;
        }
        if (g == IID_IMemInputPin) {
            AddRef();
            *out = static_cast<IMemInputPin_ *>(&pin_.mem_in_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetMultiMediaStream(IMultiMediaStream_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = ds::weak_addref(&lock_, &parent_mm_, &parent_mm_);
        return S_OK;
    }
    HRESULT WINAPI GetInformation(GUID *pPurposeId, STREAM_TYPE_ *pType) override
    {
        if (pPurposeId && !tt_mem_writable(pPurposeId, sizeof(GUID))) return E_POINTER;
        if (pType && !tt_mem_writable(pType, sizeof(*pType))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        GUID p = purpose_;
        STREAM_TYPE_ t = type_;
        pthread_mutex_unlock(&lock_);
        if (pPurposeId) *pPurposeId = p;
        if (pType) *pType = t;
        return S_OK;
    }
    HRESULT WINAPI SetSameFormat(IMediaStream_ *, DWORD) override { return S_OK; }
    HRESULT WINAPI AllocateSample(DWORD dwFlags, IStreamSample_ **ppSample) override
    {
        if (!ppSample || !tt_mem_writable(ppSample, sizeof(*ppSample))) return E_POINTER;
        *ppSample = nullptr;
        pthread_mutex_lock(&lock_);
        WAVEFORMATEX_DS f = fmt_;
        pthread_mutex_unlock(&lock_);
        auto *ad = new (std::nothrow) AMAudioDataImpl();
        if (!ad) return E_OUTOFMEMORY;
        ad->SetFormat(&f);
        IAudioStreamSample_ *as = nullptr;
        HRESULT hr = CreateSample(ad, dwFlags, &as);
        ad->Release();
        if (hr >= 0) *ppSample = as;
        return hr;
    }
    HRESULT WINAPI CreateSharedSample(IStreamSample_ *, DWORD dwFlags, IStreamSample_ **ppNewSample) override
    {
        return AllocateSample(dwFlags, ppNewSample);
    }
    HRESULT WINAPI SendEndOfStream(DWORD) override { return S_OK; }
    HRESULT WINAPI GetFormat(WAVEFORMATEX_DS *pWaveFormatCurrent) override
    {
        if (!pWaveFormatCurrent || !tt_mem_writable(pWaveFormatCurrent, sizeof(WAVEFORMATEX_DS))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        bool conn = (bool)pin_.peer_;
        WAVEFORMATEX_DS f = fmt_;
        pthread_mutex_unlock(&lock_);
        if (!conn) return MS_E_NOSTREAM_;
        *pWaveFormatCurrent = f;
        return S_OK;
    }
    HRESULT WINAPI SetFormat(const WAVEFORMATEX_DS *lpWaveFormat) override
    {
        if (!lpWaveFormat || !tt_mem_readable(lpWaveFormat, sizeof(WAVEFORMATEX_DS))) return E_POINTER;
        WAVEFORMATEX_DS w = {};
        memcpy(&w, lpWaveFormat, sizeof(w));
        asm volatile("" : "+m"(w));
        if (w.wFormatTag != 1 || (w.nChannels != 1 && w.nChannels != 2) ||
            w.nSamplesPerSec == 0 ||
            (w.wBitsPerSample != 8 && w.wBitsPerSample != 16) ||
            w.cbSize != 0)
            return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (pin_.peer_ || has_fmt_) {
            bool same = (w.wFormatTag == fmt_.wFormatTag &&
                         w.nChannels == fmt_.nChannels &&
                         w.nSamplesPerSec == fmt_.nSamplesPerSec &&
                         w.nAvgBytesPerSec == fmt_.nAvgBytesPerSec &&
                         w.nBlockAlign == fmt_.nBlockAlign &&
                         w.wBitsPerSample == fmt_.wBitsPerSample &&
                         w.cbSize == fmt_.cbSize);
            return same ? S_OK : E_INVALIDARG;
        }
        fmt_ = w;
        has_fmt_ = true;
        return S_OK;
    }
    HRESULT WINAPI CreateSample(IAudioData_ *pAudioData, DWORD dwFlags, IAudioStreamSample_ **ppSample) override
    {
        (void)dwFlags;
        if (!ppSample || !tt_mem_writable(ppSample, sizeof(*ppSample))) return E_POINTER;
        *ppSample = nullptr;
        if (!tt_probe_com_iface(pAudioData, 3, true)) return E_POINTER;
        auto *s = new (std::nothrow) AudioStreamSampleImpl(static_cast<IMediaStream_ *>(&ams_), &pin_, pAudioData);
        if (!s) return E_OUTOFMEMORY;
        *ppSample = s;
        return S_OK;
    }
};

HRESULT WINAPI AMAudioStreamAMS::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AMAudioStreamAMS::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AMAudioStreamAMS::Release() { return owner_->Release(); }
HRESULT WINAPI AMAudioStreamAMS::GetMultiMediaStream(IMultiMediaStream_ **pp) { return owner_->GetMultiMediaStream(pp); }
HRESULT WINAPI AMAudioStreamAMS::GetInformation(GUID *p, STREAM_TYPE_ *t) { return owner_->GetInformation(p, t); }
HRESULT WINAPI AMAudioStreamAMS::SetSameFormat(IMediaStream_ *s, DWORD f) { return owner_->SetSameFormat(s, f); }
HRESULT WINAPI AMAudioStreamAMS::AllocateSample(DWORD f, IStreamSample_ **pp) { return owner_->AllocateSample(f, pp); }
HRESULT WINAPI AMAudioStreamAMS::CreateSharedSample(IStreamSample_ *e, DWORD f, IStreamSample_ **pp) { return owner_->CreateSharedSample(e, f, pp); }
HRESULT WINAPI AMAudioStreamAMS::SendEndOfStream(DWORD f) { return owner_->SendEndOfStream(f); }
HRESULT WINAPI AMAudioStreamAMS::Initialize(tt::IUnknown *, DWORD, const GUID &purpose, STREAM_TYPE_ type)
{
    if (!tt_mem_readable(&purpose, sizeof(GUID))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    owner_->purpose_ = purpose;
    owner_->type_ = type;
    if (type == STREAMTYPE_WRITE_) {
        owner_->pin_.dir_ = PINDIR_OUTPUT;
        owner_->pin_.name_[0] = (WCHAR)'O';
    }
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMAudioStreamAMS::SetState(FILTER_STATE st)
{
    owner_->pin_.set_state(st);
    return S_OK;
}
HRESULT WINAPI AMAudioStreamAMS::JoinAMMultiMediaStream(IAMMultiMediaStream_ *mm)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_mm_ = mm;
    pthread_mutex_unlock(&owner_->lock_);
    ds::weak_drain(&owner_->parent_mm_);
    return S_OK;
}
HRESULT WINAPI AMAudioStreamAMS::JoinFilter(IMediaStreamFilter_ *flt)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_flt_ = flt;
    pthread_mutex_unlock(&owner_->lock_);
    ds::weak_drain(&owner_->parent_flt_);
    return S_OK;
}
HRESULT WINAPI AMAudioStreamAMS::JoinFilterGraph(IFilterGraph_ *fg)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_fg_ = fg;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}

/* DirectDraw stream sample + AMDirectDrawStream */
/* IDirectDrawSurface (v1) up to Unlock */
struct IDDSurf_AMS : tt::IUnknown {
    virtual HRESULT WINAPI s03() = 0; virtual HRESULT WINAPI s04() = 0; virtual HRESULT WINAPI s05() = 0;
    virtual HRESULT WINAPI s06() = 0; virtual HRESULT WINAPI s07() = 0; virtual HRESULT WINAPI s08() = 0;
    virtual HRESULT WINAPI s09() = 0; virtual HRESULT WINAPI s10() = 0; virtual HRESULT WINAPI s11() = 0;
    virtual HRESULT WINAPI s12() = 0; virtual HRESULT WINAPI s13() = 0; virtual HRESULT WINAPI s14() = 0;
    virtual HRESULT WINAPI s15() = 0; virtual HRESULT WINAPI s16() = 0; virtual HRESULT WINAPI s17() = 0;
    virtual HRESULT WINAPI s18() = 0; virtual HRESULT WINAPI s19() = 0; virtual HRESULT WINAPI s20() = 0;
    virtual HRESULT WINAPI s21() = 0;
    virtual HRESULT WINAPI GetSurfaceDesc(DDSD2_VMR *) = 0;
    virtual HRESULT WINAPI s23() = 0; virtual HRESULT WINAPI s24() = 0;
    virtual HRESULT WINAPI Lock(RECT *, DDSD2_VMR *, DWORD, HANDLE) = 0;
    virtual HRESULT WINAPI s26() = 0; virtual HRESULT WINAPI s27() = 0; virtual HRESULT WINAPI s28() = 0;
    virtual HRESULT WINAPI s29() = 0; virtual HRESULT WINAPI s30() = 0; virtual HRESULT WINAPI s31() = 0;
    virtual HRESULT WINAPI Unlock(void *) = 0;
};
TT_GUID(IID_IDirectDrawSurface_AMS, 0x6c14db81, 0xa733, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
constexpr DWORD kDdsdV1Size = TT_64 ? 120 : 108;   /* sizeof(DDSURFACEDESC) */

struct IDDPal_AMS : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(DWORD *) = 0;
    virtual HRESULT WINAPI GetEntries(DWORD flags, DWORD base, DWORD count, DWORD *entries) = 0;
};
TT_GUID(IID_IDirectDrawPalette_AMS, 0x6c14db84, 0xa733, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);

struct VIDEOINFO_DS {
    VIDEOINFOHEADER_ hdr;
    union {
        DWORD bmiColors[256];
        DWORD dwBitMasks[3];
        struct { DWORD dwBitMasks[3]; DWORD bmiColors[256]; } TrueColorInfo;
    };
};
static_assert(sizeof(VIDEOINFO_DS) == 1128, "VIDEOINFO_DS layout");

static HRESULT ddpf_validate_and_subtype(const DDPF_VMR &pf, GUID *out_sub)
{
    if (out_sub) *out_sub = GUID_NULL_;
    if (pf.dwSize != sizeof(DDPF_VMR)) return (HRESULT)0x88760250u; /* DDERR_INVALIDSURFACETYPE */
    if (pf.dwFlags & 0x4u /* DDPF_FOURCC */) {
        if (pf.dwRGBBitCount == 0) return E_INVALIDARG; /* dwYUVBitCount union */
        return S_OK;
    }
    if (!(pf.dwFlags & 0x40u /* DDPF_RGB */)) return (HRESULT)0x88760250u;
    if (pf.dwFlags & (0x200u /* DDPF_YUV */ | 0x800u /* PAL1 */ | 0x1000u /* PAL2 */ | 0x8u /* PAL4 */ | 0x10u /* PALTO8 */))
        return (HRESULT)0x88760250u;
    if (pf.dwRGBBitCount == 8) {
        if (!(pf.dwFlags & 0x20u /* DDPF_PALETTEINDEXED8 */)) return (HRESULT)0x88760250u;
        if (out_sub) *out_sub = MEDIASUBTYPE_RGB8;
        return S_OK;
    }
    if (pf.dwFlags & 0x20u /* DDPF_PALETTEINDEXED8 */) return (HRESULT)0x88760250u;
    if (pf.dwRGBBitCount == 16) {
        if (pf.dwRBitMask == 0x7c00u && pf.dwGBitMask == 0x03e0u && pf.dwBBitMask == 0x001fu) {
            if (out_sub) *out_sub = MEDIASUBTYPE_RGB555;
            return S_OK;
        }
        if (pf.dwRBitMask == 0xf800u && pf.dwGBitMask == 0x07e0u && pf.dwBBitMask == 0x001fu) {
            if (out_sub) *out_sub = MEDIASUBTYPE_RGB565;
            return S_OK;
        }
        return (HRESULT)0x88760250u;
    }
    if (pf.dwRGBBitCount == 24) {
        if (pf.dwRBitMask == 0xff0000u && pf.dwGBitMask == 0x00ff00u && pf.dwBBitMask == 0x0000ffu) {
            if (out_sub) *out_sub = MEDIASUBTYPE_RGB24;
            return S_OK;
        }
        return (HRESULT)0x88760250u;
    }
    if (pf.dwRGBBitCount == 32) {
        if (pf.dwRBitMask == 0xff0000u && pf.dwGBitMask == 0x00ff00u && pf.dwBBitMask == 0x0000ffu) {
            if (out_sub) *out_sub = MEDIASUBTYPE_RGB32;
            return S_OK;
        }
        return (HRESULT)0x88760250u;
    }
    return (HRESULT)0x88760250u;
}

static bool subtype_to_ddpf(const GUID &sub, DDPF_VMR *pf)
{
    memset(pf, 0, sizeof(*pf));
    pf->dwSize = sizeof(DDPF_VMR);
    if (sub == MEDIASUBTYPE_RGB8) {
        pf->dwFlags = 0x40u | 0x20u; /* DDPF_RGB | DDPF_PALETTEINDEXED8 */
        pf->dwRGBBitCount = 8;
        return true;
    }
    if (sub == MEDIASUBTYPE_RGB555) {
        pf->dwFlags = 0x40u;
        pf->dwRGBBitCount = 16;
        pf->dwRBitMask = 0x7c00u; pf->dwGBitMask = 0x03e0u; pf->dwBBitMask = 0x001fu;
        return true;
    }
    if (sub == MEDIASUBTYPE_RGB565) {
        pf->dwFlags = 0x40u;
        pf->dwRGBBitCount = 16;
        pf->dwRBitMask = 0xf800u; pf->dwGBitMask = 0x07e0u; pf->dwBBitMask = 0x001fu;
        return true;
    }
    if (sub == MEDIASUBTYPE_RGB24) {
        pf->dwFlags = 0x40u;
        pf->dwRGBBitCount = 24;
        pf->dwRBitMask = 0xff0000u; pf->dwGBitMask = 0x00ff00u; pf->dwBBitMask = 0x0000ffu;
        return true;
    }
    if (sub == MEDIASUBTYPE_RGB32) {
        pf->dwFlags = 0x40u;
        pf->dwRGBBitCount = 32;
        pf->dwRBitMask = 0xff0000u; pf->dwGBitMask = 0x00ff00u; pf->dwBBitMask = 0x0000ffu;
        return true;
    }
    return false;
}

static HRESULT build_ddraw_videoinfo_mt(AM_MEDIA_TYPE *mt, const GUID &sub, LONG bi_w, LONG bi_h,
                                        const RECT &rc_src, const RECT &rc_dst, tt::IUnknown *pal)
{
    memset(mt, 0, sizeof(*mt));
    auto *vi = (VIDEOINFO_DS *)ds::co_alloc(sizeof(VIDEOINFO_DS));
    if (!vi) return E_OUTOFMEMORY;
    memset(vi, 0, sizeof(*vi));
    DWORD depth = 32;
    if (sub == MEDIASUBTYPE_RGB24) {
        depth = 24;
    } else if (sub == MEDIASUBTYPE_RGB555) {
        depth = 16;
    } else if (sub == MEDIASUBTYPE_RGB565) {
        depth = 16;
        vi->hdr.bmiHeader.biCompression = 3 /* BI_BITFIELDS */;
        vi->dwBitMasks[0] = 0xf800u;
        vi->dwBitMasks[1] = 0x07e0u;
        vi->dwBitMasks[2] = 0x001fu;
    } else if (sub == MEDIASUBTYPE_RGB8) {
        depth = 8;
        vi->hdr.bmiHeader.biClrUsed = 256;
        if (pal && tt_probe_com_iface(pal, 3, true)) {
            tt::CallRefs prets;
            prets.hold(vi, [](void *p) { tt_CoTaskMemFree(p); });
            IDDPal_AMS *ddp = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pal->QueryInterface(IID_IDirectDrawPalette_AMS, (void **)&ddp); }
            if (qhr >= 0 && ddp) {
                prets.hold(ddp, [](void *p) { tt::com_release_safe((IDDPal_AMS *)p); });
                if (tt_probe_com_slots(ddp, { 4 })) {
                    DWORD entries[256] = {};
                    HRESULT ehr;
                    { tt::AppCall app; ehr = ddp->GetEntries(0, 0, 256, entries); }
                    if (ehr >= 0) {
                        for (int i = 0; i < 256; ++i) {
                            DWORD e = entries[i];
                            DWORD r = e & 0xffu, g = (e >> 8) & 0xffu, b = (e >> 16) & 0xffu;
                            vi->bmiColors[i] = (r << 16) | (g << 8) | b;
                        }
                    }
                }
            }
            prets.give(vi);
        }
    }
    if (bi_w < 0 || bi_h < 0 || (uint64_t)bi_w * (uint64_t)bi_h * (depth / 8u) > (uint64_t)INT32_MAX) {
        tt_CoTaskMemFree(vi);
        return E_INVALIDARG;
    }
    vi->hdr.rcSource = rc_src;
    vi->hdr.rcTarget = rc_dst;
    vi->hdr.bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
    vi->hdr.bmiHeader.biWidth = bi_w;
    vi->hdr.bmiHeader.biHeight = -bi_h;
    vi->hdr.bmiHeader.biPlanes = 1;
    vi->hdr.bmiHeader.biBitCount = (WORD)depth;
    vi->hdr.bmiHeader.biSizeImage = (DWORD)((uint64_t)bi_w * (uint64_t)bi_h * (depth / 8));
    mt->majortype = MEDIATYPE_Video;
    mt->subtype = sub;
    mt->bFixedSizeSamples = TRUE;
    mt->bTemporalCompression = FALSE;
    mt->lSampleSize = vi->hdr.bmiHeader.biSizeImage;
    mt->formattype = FORMAT_VideoInfo;
    mt->cbFormat = sizeof(VIDEOINFO_DS);
    mt->pbFormat = (BYTE *)vi;
    return S_OK;
}

class AMDirectDrawStreamImpl;
class DDStreamSampleImpl;
class DDMediaSampleTearOff final : public IDirectDrawMediaSample_ {
public:
    DDStreamSampleImpl *owner_;
    explicit DDMediaSampleTearOff(DDStreamSampleImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetSurfaceAndReleaseLock(tt::IUnknown **ppSurf, RECT *pRect) override;
    HRESULT WINAPI LockMediaSamplePointer() override { return S_OK; }
};

class DDStreamSampleImpl final : public tt::Com<DDStreamSampleImpl, IDirectDrawStreamSample_>, public AMQueuedSample {
public:
    IMediaStream_ *stream_;
    IAMMultiMediaStream_ *mm_;
    IDDSurf_AMS *surf_;   /* IDirectDrawSurface */
    void *locked_ptr_ = nullptr;
    RECT rect_{ 0, 0, 0, 0 };
    int *active_counter_ = nullptr;
    DDMediaSampleTearOff ddms_{ this };

    DDStreamSampleImpl(IMediaStream_ *s, AMStreamPin *pin, IAMMultiMediaStream_ *mm, IDDSurf_AMS *surf, const RECT *r, int *active_cnt = nullptr)
        : AMQueuedSample(pin), stream_(s), mm_(mm), surf_(surf), active_counter_(active_cnt)
    {
        if (stream_) stream_->AddRef();
        if (mm_) mm_->AddRef();
        if (surf_) surf_->AddRef();
        if (r) rect_ = *r;
        if (active_counter_) {
            pthread_mutex_lock(qpin_->lock_);
            ++(*active_counter_);
            pthread_mutex_unlock(qpin_->lock_);
        }
    }
    ~DDStreamSampleImpl()
    {
        qpin_->forget(this);
        if (active_counter_) {
            pthread_mutex_lock(qpin_->lock_);
            --(*active_counter_);
            pthread_mutex_unlock(qpin_->lock_);
        }
        if (surf_) surf_->Release();
        if (mm_) mm_->Release();
        if (stream_) stream_->Release();
    }
    void ref_internal() { tt::Com<DDStreamSampleImpl, IDirectDrawStreamSample_>::AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IStreamSample_ || g == IID_IDirectDrawStreamSample_) {
            AddRef();
            *out = static_cast<IDirectDrawStreamSample_ *>(this);
            return S_OK;
        }
        if (g == IID_IDirectDrawMediaSample_) {
            AddRef();
            *out = static_cast<IDirectDrawMediaSample_ *>(&ddms_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetMediaStream(IMediaStream_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = stream_;
        if (stream_) stream_->AddRef();
        return stream_ ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetSampleTimes(STREAM_TIME_ *st, STREAM_TIME_ *en, STREAM_TIME_ *cur) override { return am_sample_times(this, st, en, cur); }
    HRESULT WINAPI SetSampleTimes(const STREAM_TIME_ *st, const STREAM_TIME_ *en) override { return am_set_sample_times(this, st, en); }
    HRESULT WINAPI Update(DWORD flags, HANDLE ev, void *apc, DWORD apc_data) override { return qpin_->update(this, flags, ev, apc, apc_data); }
    HRESULT WINAPI CompletionStatus(DWORD flags, DWORD ms) override { return qpin_->completion_status(this, flags, ms); }
    void pin_addref() override { ref_internal(); }
    void pin_release() override { Release(); }
    void snapshot_rect(RECT &rc) const override { rc = rect_; }
    /* called unlocked: one frame (rows top-down, `stride` apart) into the snapshotted rectangle */
    HRESULT copy_frame(const BYTE *src, LONG stride, LONG w, LONG h, LONG bpp, const RECT &rc_in) override
    {
        if (!surf_ || !tt_probe_com_slots(surf_, { 25, 32 })) return E_POINTER;
        RECT rc = rc_in;
        DDSD2_VMR d{};
        d.dwSize = kDdsdV1Size;
        HRESULT hr;
        { tt::AppCall app; hr = surf_->Lock(&rc, &d, 1 /* DDLOCK_WAIT */, nullptr); }
        if (hr < 0) return hr;
        LONG rows = (rc.bottom > rc.top) ? std::min<LONG>(rc.bottom - rc.top, h) : 0;
        size_t dst_row = (rc.right > rc.left) ? (size_t)(rc.right - rc.left) * d.pf.dwRGBBitCount / 8 : 0;
        size_t src_row = (size_t)w * (size_t)bpp / 8;
        size_t n = std::min(dst_row, src_row);
        BYTE *dst = (BYTE *)d.lpSurface;
        if (dst && rows > 0 && n > 0) {
            for (LONG y = 0; y < rows; ++y) {
                BYTE *dl = dst + (ptrdiff_t)y * d.lPitch;
                const BYTE *sl = src + (ptrdiff_t)y * stride;
                if (!tt_mem_writable(dl, n) || !tt_mem_readable(sl, n)) {
                    { tt::AppCall app; surf_->Unlock(d.lpSurface); }
                    return E_POINTER;
                }
                memcpy(dl, sl, n);
            }
        }
        HRESULT uhr;
        { tt::AppCall app; uhr = surf_->Unlock(d.lpSurface); }
        return uhr;
    }
    HRESULT WINAPI GetSurface(tt::IUnknown **ppSurf, RECT *pRect) override
    {
        if (ppSurf && !tt_mem_writable(ppSurf, sizeof(*ppSurf))) return E_POINTER;
        if (pRect && !tt_mem_writable(pRect, sizeof(RECT))) return E_POINTER;
        if (ppSurf) *ppSurf = nullptr;
        if (pRect) {
            RECT r = tt::locked_copy(*qpin_->lock_, rect_);
            if (!tt_poke_copy(pRect, &r, sizeof(r))) return E_POINTER;
        }
        if (ppSurf) {
            if (surf_) surf_->AddRef();
            if (!tt_poke(ppSurf, static_cast<tt::IUnknown *>(surf_))) {
                if (surf_) surf_->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetRect(const RECT *pRect) override
    {
        RECT r{};
        if (!pRect || !tt_mem_readable(pRect, sizeof(RECT)) || !tt_peek_copy(&r, pRect, sizeof(r))) return E_POINTER;
        tt::ScopedLock l(*qpin_->lock_);
        rect_ = r;
        return S_OK;
    }
};

static pthread_mutex_t ddas_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> live_ddas;

/* Direct-to-surface IMediaSample returned by AMDirectDrawStreamImpl::AllocTearOff::GetBuffer */
class DDAllocatorSample final : public IMediaSample_ {
    LONG refs_ = 1;
public:
    DDStreamSampleImpl *ds_;
    BYTE *ptr_ = nullptr;
    LONG size_ = 0;
    AM_MEDIA_TYPE mt_{};
    bool has_mt_ = false;
    bool sync_point_ = true;
    bool discontinuity_ = false;
    bool received_ = false;

    DDAllocatorSample(DDStreamSampleImpl *ds, BYTE *ptr, LONG sz, const AM_MEDIA_TYPE *mt, bool expose_mt)
        : ds_(ds), ptr_(ptr), size_(sz), has_mt_(expose_mt)
    {
        if (mt) safe_mt_copy(&mt_, mt);
        tt::ScopedLock l(ddas_live_lock);
        live_ddas.insert(static_cast<IMediaSample_ *>(this));
    }
    void unreg()
    {
        tt::ScopedLock l(ddas_live_lock);
        live_ddas.erase(static_cast<IMediaSample_ *>(this));
    }
    static void clear_checkout_state(void *p)
    {
        auto *ds = static_cast<DDStreamSampleImpl *>(p);
        if (!ds || !ds->qpin_) return;
        tt_mutex_lock_plain(ds->qpin_->lock_);
        ds->checked_out_ = false;
        pthread_cond_broadcast(&ds->qpin_->cv_);
        tt_mutex_unlock_plain(ds->qpin_->lock_);
    }
    static void unlock_surface_unwind(void *p)
    {
        auto *d = static_cast<DDStreamSampleImpl *>(p);
        if (!d) return;
        void *lp = d->locked_ptr_;
        d->locked_ptr_ = nullptr;
        if (lp && d->surf_ && tt_probe_com_slots(d->surf_, { 32 })) {
            tt::AppCall app;
            d->surf_->Unlock(lp);
        }
    }
    ~DDAllocatorSample()
    {
        unreg();
        ds::mt_free(&mt_);
        if (ds_) {
            tt::CallRefs ds_ref;
            ds_ref.hold(ds_);
            tt::UnwindUndo u_state(ds_, clear_checkout_state, true);
            if (ds_->surf_ && ptr_ && tt_probe_com_slots(ds_->surf_, { 32 })) {
                tt::AppCall app;
                ds_->surf_->Unlock(ptr_);
            }
            {
                tt::ScopedLock l(*ds_->qpin_->lock_);
                ds_->checked_out_ = false;
                ds_->mt_sent_ = true;
                u_state.end();
                if (received_ && ds_->pending_) {
                    if (ds_->continuous_) {
                        auto &upd = ds_->qpin_->updates_;
                        upd.erase(std::remove(upd.begin(), upd.end(), static_cast<AMQueuedSample *>(ds_)), upd.end());
                        upd.push_back(ds_);
                        ds_->update_hr_ = S_OK;
                    } else {
                        ds_->qpin_->complete_locked(ds_, S_OK);
                    }
                }
                pthread_cond_broadcast(&ds_->qpin_->cv_);
            }
        }
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMediaSample) {
            AddRef();
            *out = static_cast<IMediaSample_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) { unreg(); delete this; }
        return (ULONG)r;
    }
    void mark_received()
    {
        pthread_mutex_lock(ds_->qpin_->lock_);
        received_ = true;
        pthread_mutex_unlock(ds_->qpin_->lock_);
    }
    HRESULT WINAPI GetPointer(BYTE **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = ptr_;
        return S_OK;
    }
    LONG WINAPI GetSize() override { return size_; }
    HRESULT WINAPI GetTime(REFERENCE_TIME *st, REFERENCE_TIME *en) override
    {
        if (!st || !en || !tt_mem_writable(st, sizeof(*st)) || !tt_mem_writable(en, sizeof(*en))) return E_POINTER;
        REFERENCE_TIME s_val, e_val;
        {
            tt::ScopedLock l(*ds_->qpin_->lock_);
            s_val = ds_->start_;
            e_val = ds_->end_;
        }
        if (!tt_poke_copy(st, &s_val, sizeof(s_val)) || !tt_poke_copy(en, &e_val, sizeof(e_val))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetTime(REFERENCE_TIME *st, REFERENCE_TIME *en) override
    {
        REFERENCE_TIME s_val = 0, e_val = 0;
        if (st && (!tt_mem_readable(st, sizeof(*st)) || !tt_peek_copy(&s_val, st, sizeof(s_val)))) return E_POINTER;
        if (en && (!tt_mem_readable(en, sizeof(*en)) || !tt_peek_copy(&e_val, en, sizeof(e_val)))) return E_POINTER;
        tt::ScopedLock l(*ds_->qpin_->lock_);
        if (st) ds_->start_ = s_val;
        if (en) ds_->end_ = e_val;
        return S_OK;
    }
    HRESULT WINAPI IsSyncPoint() override { return sync_point_ ? S_OK : S_FALSE; }
    HRESULT WINAPI SetSyncPoint(BOOL v) override { sync_point_ = v != 0; return S_OK; }
    HRESULT WINAPI IsPreroll() override
    {
        pthread_mutex_lock(ds_->qpin_->lock_);
        bool p = ds_->preroll_;
        pthread_mutex_unlock(ds_->qpin_->lock_);
        return p ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetPreroll(BOOL v) override
    {
        pthread_mutex_lock(ds_->qpin_->lock_);
        ds_->preroll_ = v != 0;
        pthread_mutex_unlock(ds_->qpin_->lock_);
        return S_OK;
    }
    LONG WINAPI GetActualDataLength() override { return size_; }
    HRESULT WINAPI SetActualDataLength(LONG len) override { return len == size_ ? S_OK : E_FAIL; }
    HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!has_mt_) return S_FALSE;
        auto *out = (AM_MEDIA_TYPE *)ds::co_alloc(sizeof(AM_MEDIA_TYPE));
        if (!out) return E_OUTOFMEMORY;
        memset(out, 0, sizeof(*out));
        HRESULT hr = safe_mt_copy(out, &mt_);
        if (hr < 0) { tt_CoTaskMemFree(out); return hr; }
        *pp = out;
        return S_OK;
    }
    HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *pmt) override
    {
        if (!pmt) return S_OK;
        if (!tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
        if (pmt->majortype != mt_.majortype || pmt->subtype != mt_.subtype ||
            pmt->formattype != FORMAT_VideoInfo || !pmt->pbFormat || pmt->cbFormat < sizeof(VIDEOINFOHEADER_) ||
            !tt_mem_readable(pmt->pbFormat, sizeof(VIDEOINFOHEADER_)))
            return VFW_E_TYPE_NOT_ACCEPTED;
        const auto *nv = (const VIDEOINFOHEADER_ *)pmt->pbFormat;
        const auto *ov = (const VIDEOINFOHEADER_ *)mt_.pbFormat;
        if (!ov || nv->bmiHeader.biWidth != ov->bmiHeader.biWidth ||
            nv->bmiHeader.biHeight != ov->bmiHeader.biHeight ||
            nv->bmiHeader.biBitCount != ov->bmiHeader.biBitCount)
            return VFW_E_TYPE_NOT_ACCEPTED;
        return S_OK;
    }
    HRESULT WINAPI IsDiscontinuity() override { return discontinuity_ ? S_OK : S_FALSE; }
    HRESULT WINAPI SetDiscontinuity(BOOL v) override { discontinuity_ = v != 0; return S_OK; }
    HRESULT WINAPI GetMediaTime(LONGLONG *, LONGLONG *) override { return E_NOTIMPL; } /* Win11 amstream parity */
    HRESULT WINAPI SetMediaTime(LONGLONG *, LONGLONG *) override { return E_NOTIMPL; } /* Win11 amstream parity */
};

static DDAllocatorSample *acquire_own_ddas(IMediaSample_ *ms)
{
    if (!ms) return nullptr;
    tt::ScopedLock l(ddas_live_lock);
    if (!live_ddas.count(ms)) return nullptr;
    auto *d = static_cast<DDAllocatorSample *>(ms);
    return d->try_addref() ? d : nullptr;
}
static void ddas_mark_received(DDAllocatorSample *ddas) { ddas->mark_received(); }
static void ddas_release(DDAllocatorSample *ddas) { ddas->Release(); }

HRESULT WINAPI DDMediaSampleTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DDMediaSampleTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DDMediaSampleTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DDMediaSampleTearOff::GetSurfaceAndReleaseLock(tt::IUnknown **ppSurf, RECT *pRect)
{
    return owner_->GetSurface(ppSurf, pRect);
}
class AMDDStreamAMS final : public IAMMediaStream_ {
public:
    AMDirectDrawStreamImpl *owner_;
    explicit AMDDStreamAMS(AMDirectDrawStreamImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMultiMediaStream(IMultiMediaStream_ **pp) override;
    HRESULT WINAPI GetInformation(GUID *pPurposeId, STREAM_TYPE_ *pType) override;
    HRESULT WINAPI SetSameFormat(IMediaStream_ *s, DWORD f) override;
    HRESULT WINAPI AllocateSample(DWORD f, IStreamSample_ **pp) override;
    HRESULT WINAPI CreateSharedSample(IStreamSample_ *e, DWORD f, IStreamSample_ **pp) override;
    HRESULT WINAPI SendEndOfStream(DWORD f) override;
    HRESULT WINAPI Initialize(tt::IUnknown *src, DWORD f, const GUID &purpose, STREAM_TYPE_ type) override;
    HRESULT WINAPI SetState(FILTER_STATE st) override;
    HRESULT WINAPI JoinAMMultiMediaStream(IAMMultiMediaStream_ *mm) override;
    HRESULT WINAPI JoinFilter(IMediaStreamFilter_ *flt) override;
    HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *fg) override;
};

class AMDirectDrawStreamImpl final : public tt::AggCom<AMDirectDrawStreamImpl, IDirectDrawMediaStream_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GUID purpose_ = MSPID_PrimaryVideo;
    STREAM_TYPE_ type_ = STREAMTYPE_READ_;
    IAMMultiMediaStream_ *parent_mm_ = nullptr;
    IMediaStreamFilter_ *parent_flt_ = nullptr;
    IFilterGraph_ *parent_fg_ = nullptr;
    std::shared_ptr<tt::IUnknown> ddraw_;
    std::shared_ptr<tt::IUnknown> palette_;
    DDSD2_VMR fmt_{};
    bool has_fmt_ = false;
    bool has_explicit_pf_ = false;
    int active_samples_ = 0;
    STREAM_TIME_ frame_time_ = 333333; /* ~30 fps */
    AMDDStreamAMS ams_{ this };

    /* lock_ held */
    void current_format_locked(DWORD *out_w, DWORD *out_h, DDPF_VMR *out_pf, GUID *out_sub) const
    {
        DWORD w = (has_fmt_ && (fmt_.dwFlags & (0x4u | 0x2u)) && fmt_.dwWidth)
                      ? fmt_.dwWidth : (pin_.pref_w_ > 0 ? (DWORD)pin_.pref_w_ : 100u);
        DWORD h = (has_fmt_ && (fmt_.dwFlags & (0x4u | 0x2u)) && fmt_.dwHeight)
                      ? fmt_.dwHeight : (pin_.pref_h_ > 0 ? (DWORD)pin_.pref_h_ : 100u);
        DDPF_VMR pf{};
        GUID sub = GUID_NULL_;
        if (has_fmt_ && (fmt_.dwFlags & 0x1000u) && fmt_.pf.dwFlags) {
            pf = fmt_.pf;
            ddpf_validate_and_subtype(pf, &sub);
        } else if (pin_.peer_ && pin_.mt_) {
            sub = pin_.mt_->subtype;
            subtype_to_ddpf(sub, &pf);
        } else if (pin_.has_ddraw_) {
            sub = MEDIASUBTYPE_RGB32;
            subtype_to_ddpf(sub, &pf);
        } else {
            sub = MEDIASUBTYPE_RGB8;
            subtype_to_ddpf(sub, &pf);
        }
        if (out_w) *out_w = w;
        if (out_h) *out_h = h;
        if (out_pf) *out_pf = pf;
        if (out_sub) *out_sub = sub;
    }

    struct AllocTearOff final : IMemAllocator_ {
        AMDirectDrawStreamImpl *owner_;
        ALLOCATOR_PROPERTIES props_{ 1, 10000, 1, 0 };
        bool committed_ = false;
        explicit AllocTearOff(AMDirectDrawStreamImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        LONG calc_buf_size_locked() const
        {
            DWORD w = 100, h = 100;
            DDPF_VMR pf{};
            owner_->current_format_locked(&w, &h, &pf, nullptr);
            DWORD bpp = pf.dwRGBBitCount ? pf.dwRGBBitCount / 8 : 1;
            if (!bpp) bpp = 1;
            uint64_t bytes = (uint64_t)w * (uint64_t)h * bpp;
            if (bytes > (uint64_t)INT32_MAX) bytes = (uint64_t)INT32_MAX;
            return (LONG)bytes;
        }
        HRESULT WINAPI SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *actual) override
        {
            ALLOCATOR_PROPERTIES r{};
            if (!req || !actual || !tt_mem_readable(req, sizeof(*req)) || !tt_mem_writable(actual, sizeof(*actual)) ||
                !tt_peek_copy(&r, req, sizeof(r)))
                return E_POINTER;
            if (r.cbAlign <= 0) return (HRESULT)0x8004020Eu; /* VFW_E_BADALIGN */
            ALLOCATOR_PROPERTIES p{};
            {
                tt::ScopedLock l(owner_->lock_);
                if (committed_) return (HRESULT)0x8004020Fu /* VFW_E_ALREADY_COMMITTED */;
                props_.cBuffers = r.cBuffers > 0 ? r.cBuffers : 1;
                props_.cbBuffer = calc_buf_size_locked();
                props_.cbAlign = 1;
                props_.cbPrefix = 0;
                p = props_;
            }
            return tt_poke_copy(actual, &p, sizeof(p)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetProperties(ALLOCATOR_PROPERTIES *props) override
        {
            if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
            ALLOCATOR_PROPERTIES p{};
            {
                tt::ScopedLock l(owner_->lock_);
                props_.cbBuffer = calc_buf_size_locked();
                p = props_;
            }
            return tt_poke_copy(props, &p, sizeof(p)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI Commit() override
        {
            pthread_mutex_lock(&owner_->lock_);
            committed_ = true;
            pthread_cond_broadcast(&owner_->pin_.cv_);
            pthread_mutex_unlock(&owner_->lock_);
            return S_OK;
        }
        HRESULT WINAPI Decommit() override
        {
            pthread_mutex_lock(&owner_->lock_);
            committed_ = false;
            pthread_cond_broadcast(&owner_->pin_.cv_);
            pthread_mutex_unlock(&owner_->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetBuffer(IMediaSample_ **out, REFERENCE_TIME *, REFERENCE_TIME *, DWORD) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            DDStreamSampleImpl *ds = nullptr;
            bool expose_mt = false;
            RECT rc_dst{};
            std::shared_ptr<tt::IUnknown> pal;
            /* Unwind order on SEH: 1) u_unlock (off tt_nosuspend), 2) u_state (checked_out_=false + broadcast),
             * 3) ds_ref (ds->Release() off tt_nosuspend). On TerminateThread: only u_state (at_end=true) runs. */
            tt::CallRefs ds_ref;
            tt::UnwindUndo u_state(nullptr, DDAllocatorSample::clear_checkout_state, true);
            tt::UnwindUndo u_unlock(nullptr, DDAllocatorSample::unlock_surface_unwind, false);
            {
                tt::ScopedLock l(owner_->lock_);
                for (;;) {
                    if (!committed_ || owner_->pin_.flushing_ || tt_process_only_exiter())
                        return (HRESULT)0x80040211u; /* VFW_E_NOT_COMMITTED */
                    for (auto *cand : owner_->pin_.updates_) {
                        if (!cand->checked_out_) {
                            ds = static_cast<DDStreamSampleImpl *>(cand);
                            ds->checked_out_ = true;
                            expose_mt = !ds->mt_sent_;
                            rc_dst = ds->rect_;
                            ds->ref_internal();
                            ds_ref.hold(ds);
                            u_state.held(ds);
                            pal = owner_->palette_;
                            break;
                        }
                    }
                    if (ds) break;
                    pthread_cond_wait(&owner_->pin_.cv_, &owner_->lock_);
                }
            }
            auto abort_checkout = [&](HRESULT err) -> HRESULT {
                {
                    tt::ScopedLock l(owner_->lock_);
                    ds->checked_out_ = false;
                    u_state.end();
                    pthread_cond_broadcast(&owner_->pin_.cv_);
                }
                ds_ref.undo(ds);
                return err;
            };
            if (!ds->surf_ || !tt_probe_com_slots(ds->surf_, { 25, 32 }))
                return abort_checkout(E_POINTER);
            DDSD2_VMR ddsd{};
            ddsd.dwSize = kDdsdV1Size;
            HRESULT lhr;
            { tt::AppCall app; lhr = ds->surf_->Lock(nullptr, &ddsd, 1 /* DDLOCK_WAIT */, nullptr); }
            if (lhr < 0 || !ddsd.lpSurface)
                return abort_checkout(lhr < 0 ? lhr : E_FAIL);
            ds->locked_ptr_ = ddsd.lpSurface;
            u_unlock.held(ds);
            GUID sub = MEDIASUBTYPE_RGB32;
            ddpf_validate_and_subtype(ddsd.pf, &sub);
            LONG bpp = ddsd.pf.dwRGBBitCount ? (LONG)(ddsd.pf.dwRGBBitCount / 8) : 4;
            if (!bpp) bpp = 1;
            uint64_t pitch64 = ddsd.lPitch > 0 ? (uint64_t)ddsd.lPitch : ((uint64_t)ddsd.dwWidth * (uint64_t)bpp);
            uint64_t h64 = (uint64_t)ddsd.dwHeight;
            uint64_t sz64 = pitch64 * h64;
            auto abort_lock = [&](HRESULT err) -> HRESULT {
                u_unlock.end();
                DDAllocatorSample::unlock_surface_unwind(ds);
                return abort_checkout(err);
            };
            if (!pitch64 || !h64 || pitch64 > (uint64_t)INT32_MAX || h64 > (uint64_t)INT32_MAX || sz64 > (uint64_t)INT32_MAX)
                return abort_lock(E_OUTOFMEMORY);
            LONG pitch = (LONG)pitch64;
            LONG bi_w = pitch / bpp;
            LONG bi_h = (LONG)h64;
            LONG sz = (LONG)sz64;
            RECT rc_src = { 0, 0, rc_dst.right - rc_dst.left, rc_dst.bottom - rc_dst.top };
            AM_MEDIA_TYPE mt{};
            HRESULT mhr = build_ddraw_videoinfo_mt(&mt, sub, bi_w, bi_h, rc_src, rc_dst, pal.get());
            if (mhr < 0) return abort_lock(mhr);
            auto *ms = new (std::nothrow) DDAllocatorSample(ds, (BYTE *)ddsd.lpSurface, sz, &mt, expose_mt);
            ds::mt_free(&mt);
            if (!ms) return abort_lock(E_OUTOFMEMORY);
            ds->locked_ptr_ = nullptr;
            u_unlock.end();
            u_state.end();
            ds_ref.give(ds);
            *out = ms;
            return S_OK;
        }
        HRESULT WINAPI ReleaseBuffer(IMediaSample_ *) override { return S_OK; }
    } alloc_to_{ this };
    AMStreamPin pin_{ static_cast<IDirectDrawMediaStream_ *>(this), &lock_, &parent_flt_, MEDIATYPE_Video, DSW("I{A35FF56A-9FDA-11D0-8FDF-00C04FD9189D}"), nullptr, &alloc_to_, nullptr, &frame_time_ };

    ~AMDirectDrawStreamImpl()
    {
        pin_.Disconnect();
        palette_.reset();
        ddraw_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IDirectDrawMediaStream_) {
            AddRef();
            *out = static_cast<IDirectDrawMediaStream_ *>(this);
            return S_OK;
        }
        if (g == IID_IMediaStream_ || g == IID_IAMMediaStream_) {
            AddRef();
            *out = static_cast<IAMMediaStream_ *>(&ams_);
            return S_OK;
        }
        if (g == IID_IPin) {
            AddRef();
            *out = static_cast<IPin_ *>(&pin_);
            return S_OK;
        }
        if (g == IID_IMemInputPin) {
            AddRef();
            *out = static_cast<IMemInputPin_ *>(&pin_.mem_in_);
            return S_OK;
        }
        if (g == IID_IMemAllocator) {
            AddRef();
            *out = static_cast<IMemAllocator_ *>(&alloc_to_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetMultiMediaStream(IMultiMediaStream_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = ds::weak_addref(&lock_, &parent_mm_, &parent_mm_);
        return S_OK;
    }
    HRESULT WINAPI GetInformation(GUID *pPurposeId, STREAM_TYPE_ *pType) override
    {
        if (pPurposeId && !tt_mem_writable(pPurposeId, sizeof(GUID))) return E_POINTER;
        if (pType && !tt_mem_writable(pType, sizeof(*pType))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        GUID p = purpose_;
        STREAM_TYPE_ t = type_;
        pthread_mutex_unlock(&lock_);
        if (pPurposeId) *pPurposeId = p;
        if (pType) *pType = t;
        return S_OK;
    }
    HRESULT WINAPI SetSameFormat(IMediaStream_ *, DWORD) override { return S_OK; }
    HRESULT WINAPI AllocateSample(DWORD dwFlags, IStreamSample_ **ppSample) override
    {
        if (!ppSample || !tt_mem_writable(ppSample, sizeof(*ppSample))) return E_POINTER;
        *ppSample = nullptr;
        IDirectDrawStreamSample_ *s = nullptr;
        HRESULT hr = CreateSample(nullptr, nullptr, dwFlags, &s);
        if (hr >= 0) *ppSample = s;
        return hr;
    }
    HRESULT WINAPI CreateSharedSample(IStreamSample_ *, DWORD dwFlags, IStreamSample_ **ppNewSample) override
    {
        return AllocateSample(dwFlags, ppNewSample);
    }
    HRESULT WINAPI SendEndOfStream(DWORD) override { return S_OK; }
    HRESULT WINAPI GetFormat(void *pCur, tt::IUnknown **ppPal, void *pDes, DWORD *pdwFlags) override
    {
        if (ppPal && !tt_mem_writable(ppPal, sizeof(*ppPal))) return E_POINTER;
        if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(*pdwFlags))) return E_POINTER;
        if (pCur && !tt_mem_writable(pCur, kDdsdV1Size)) return E_POINTER;
        if (pDes && !tt_mem_writable(pDes, kDdsdV1Size)) return E_POINTER;
        DWORD w = 0, h = 0;
        DDPF_VMR pf{};
        bool explicit_pf = false;
        std::shared_ptr<tt::IUnknown> pal;
        pthread_mutex_lock(&lock_);
        if (!pin_.peer_) {
            pthread_mutex_unlock(&lock_);
            return MS_E_NOSTREAM_;
        }
        current_format_locked(&w, &h, &pf, nullptr);
        explicit_pf = has_explicit_pf_;
        pal = palette_;
        pthread_mutex_unlock(&lock_);
        auto fill_desc = [&](void *dst, DWORD flags) {
            auto *d = reinterpret_cast<DDSD2_VMR *>(dst);
            d->dwFlags = flags;
            d->dwWidth = w;
            d->dwHeight = h;
            d->pf = pf;
            d->caps.dwCaps = 0x40u /* DDSCAPS_OFFSCREENPLAIN */ | 0x800u /* DDSCAPS_SYSTEMMEMORY */;
        };
        if (pCur) fill_desc(pCur, 0x1u | 0x2u | 0x4u | (explicit_pf ? 0x1000u : 0u));
        if (pDes) fill_desc(pDes, 0x2u | 0x4u);
        if (ppPal) {
            *ppPal = pal.get();
            if (pal) pal->AddRef();
        }
        if (pdwFlags) *pdwFlags = 0;
        return S_OK;
    }
    HRESULT WINAPI SetFormat(const void *pDesc, tt::IUnknown *pPal) override
    {
        if (!pDesc || !tt_mem_readable(pDesc, 4)) return E_POINTER;
        if (pPal && !tt_probe_com_iface(pPal, 3, true)) return E_POINTER;
        DWORD dsz = 0;
        memcpy(&dsz, pDesc, sizeof(DWORD));
        if (dsz != kDdsdV1Size) return E_INVALIDARG;
        if (!tt_mem_readable(pDesc, kDdsdV1Size)) return E_INVALIDARG;
        DDSD2_VMR next_fmt{};
        memcpy(&next_fmt, pDesc, kDdsdV1Size);
        GUID new_sub = GUID_NULL_;
        if (next_fmt.dwFlags & 0x1000u /* DDSD_PIXELFORMAT */) {
            HRESULT vhr = ddpf_validate_and_subtype(next_fmt.pf, &new_sub);
            if (vhr < 0) return vhr;
        }
        std::shared_ptr<tt::IUnknown> np = make_com_shared(pPal);
        std::shared_ptr<tt::IUnknown> old_pal;
        std::shared_ptr<IPin_> peer_snap;
        bool using_ours = false;
        bool need_change = false;
        DWORD cur_w = 0, cur_h = 0;
        DDPF_VMR cur_pf{};
        GUID cur_sub = GUID_NULL_;
        bool same_fmt = true;

        pthread_mutex_lock(&lock_);
        current_format_locked(&cur_w, &cur_h, &cur_pf, &cur_sub);
        if (next_fmt.dwFlags & (0x4u | 0x2u)) {
            if (next_fmt.dwWidth != cur_w || next_fmt.dwHeight != cur_h) same_fmt = false;
        }
        if (next_fmt.dwFlags & 0x1000u) {
            if (memcmp(&next_fmt.pf, &cur_pf, sizeof(DDPF_VMR)) != 0) same_fmt = false;
        }
        if (active_samples_ > 0 && next_fmt.dwFlags != 0 && !same_fmt) {
            pthread_mutex_unlock(&lock_);
            return (HRESULT)0x80040401u; /* MS_E_SAMPLEALLOC */
        }
        peer_snap = pin_.peer_;
        using_ours = pin_.using_stream_alloc_;
        need_change = (peer_snap && next_fmt.dwFlags != 0 && !same_fmt);
        if (!need_change) {
            if (next_fmt.dwFlags == 0) {
                pin_.has_pf_constraint_ = false;
                pin_.has_dim_constraint_ = false;
                has_explicit_pf_ = false;
            } else {
                if (next_fmt.dwFlags & (0x4u | 0x2u)) {
                    fmt_.dwWidth = next_fmt.dwWidth;
                    fmt_.dwHeight = next_fmt.dwHeight;
                    fmt_.dwFlags |= (0x4u | 0x2u);
                    if (next_fmt.dwFlags & 0x2u /* DDSD_HEIGHT */) {
                        pin_.has_dim_constraint_ = true;
                        pin_.dim_constraint_w_ = (LONG)next_fmt.dwWidth;
                        pin_.dim_constraint_h_ = (LONG)next_fmt.dwHeight;
                    } else {
                        pin_.has_dim_constraint_ = false;
                    }
                } else {
                    pin_.has_dim_constraint_ = false;
                }
                if (next_fmt.dwFlags & 0x1000u) {
                    fmt_.pf = next_fmt.pf;
                    fmt_.dwFlags |= 0x1000u;
                    has_explicit_pf_ = true;
                    pin_.has_pf_constraint_ = true;
                    pin_.pf_constraint_sub_ = new_sub;
                } else {
                    has_explicit_pf_ = false;
                    pin_.has_pf_constraint_ = false;
                }
                if (next_fmt.dwFlags & 0x1u) {
                    fmt_.caps = next_fmt.caps;
                    fmt_.dwFlags |= 0x1u;
                }
                has_fmt_ = true;
            }
            old_pal.swap(palette_);
            palette_.swap(np);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        pthread_mutex_unlock(&lock_);

        /* Connected and format actually changed. */
        if (using_ours) {
            GUID qa_sub = (next_fmt.dwFlags & 0x1000u) ? new_sub : cur_sub;
            LONG qa_w = (LONG)next_fmt.dwWidth;
            LONG qa_h = (LONG)next_fmt.dwHeight;
            RECT rc = { 0, 0, qa_w, qa_h };
            AM_MEDIA_TYPE qa_mt{};
            HRESULT bhr = build_ddraw_videoinfo_mt(&qa_mt, qa_sub, qa_w, qa_h, rc, rc, np.get());
            if (bhr < 0) return bhr;
            HRESULT qhr = peer_snap->QueryAccept(&qa_mt);
            ds::mt_free(&qa_mt);
            if (qhr != S_OK) return (HRESULT)0x88760250u; /* DDERR_INVALIDSURFACETYPE */
            pthread_mutex_lock(&lock_);
            if (next_fmt.dwFlags & (0x4u | 0x2u)) {
                fmt_.dwWidth = next_fmt.dwWidth;
                fmt_.dwHeight = next_fmt.dwHeight;
                fmt_.dwFlags |= (0x4u | 0x2u);
                if (next_fmt.dwFlags & 0x2u /* DDSD_HEIGHT */) {
                    pin_.has_dim_constraint_ = true;
                    pin_.dim_constraint_w_ = (LONG)next_fmt.dwWidth;
                    pin_.dim_constraint_h_ = (LONG)next_fmt.dwHeight;
                } else {
                    pin_.has_dim_constraint_ = false;
                }
            } else {
                pin_.has_dim_constraint_ = false;
            }
            if (next_fmt.dwFlags & 0x1000u) {
                fmt_.pf = next_fmt.pf;
                fmt_.dwFlags |= 0x1000u;
                has_explicit_pf_ = true;
                pin_.has_pf_constraint_ = true;
                pin_.pf_constraint_sub_ = new_sub;
            } else {
                has_explicit_pf_ = false;
                pin_.has_pf_constraint_ = false;
            }
            has_fmt_ = true;
            old_pal.swap(palette_);
            palette_.swap(np);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }

        /* Not using our allocator: reconnect upstream with NULL media type so peer enumerates. */
        DDSD2_VMR saved_fmt{};
        bool saved_has_fmt = false, saved_explicit_pf = false;
        bool saved_has_pf_c = false, saved_has_dim_c = false;
        GUID saved_pf_c = GUID_NULL_;
        LONG saved_dw = 0, saved_dh = 0;
        std::shared_ptr<AM_MEDIA_TYPE> old_mt;
        pthread_mutex_lock(&lock_);
        saved_fmt = fmt_;
        saved_has_fmt = has_fmt_;
        saved_explicit_pf = has_explicit_pf_;
        saved_has_pf_c = pin_.has_pf_constraint_;
        saved_pf_c = pin_.pf_constraint_sub_;
        saved_has_dim_c = pin_.has_dim_constraint_;
        saved_dw = pin_.dim_constraint_w_;
        saved_dh = pin_.dim_constraint_h_;
        old_mt = pin_.mt_;
        if (next_fmt.dwFlags & (0x4u | 0x2u)) {
            pin_.has_dim_constraint_ = true;
            pin_.dim_constraint_w_ = (LONG)next_fmt.dwWidth;
            pin_.dim_constraint_h_ = (LONG)next_fmt.dwHeight;
        } else {
            pin_.has_dim_constraint_ = false;
        }
        if (next_fmt.dwFlags & 0x1000u) {
            pin_.has_pf_constraint_ = true;
            pin_.pf_constraint_sub_ = new_sub;
        } else {
            pin_.has_pf_constraint_ = false;
        }
        pthread_mutex_unlock(&lock_);

        peer_snap->Disconnect();
        pin_.Disconnect();
        HRESULT chr = peer_snap->Connect(&pin_, nullptr);
        if (chr >= 0) {
            old_mt.reset();
            pthread_mutex_lock(&lock_);
            if (next_fmt.dwFlags & (0x4u | 0x2u)) {
                fmt_.dwWidth = next_fmt.dwWidth;
                fmt_.dwHeight = next_fmt.dwHeight;
                fmt_.dwFlags |= (0x4u | 0x2u);
            }
            if (next_fmt.dwFlags & 0x1000u) {
                fmt_.pf = next_fmt.pf;
                fmt_.dwFlags |= 0x1000u;
                has_explicit_pf_ = true;
            }
            has_fmt_ = true;
            old_pal.swap(palette_);
            palette_.swap(np);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }

        /* Reconnect failed: restore previous constraints and reconnect with old_mt. */
        pthread_mutex_lock(&lock_);
        fmt_ = saved_fmt;
        has_fmt_ = saved_has_fmt;
        has_explicit_pf_ = saved_explicit_pf;
        pin_.has_pf_constraint_ = saved_has_pf_c;
        pin_.pf_constraint_sub_ = saved_pf_c;
        pin_.has_dim_constraint_ = saved_has_dim_c;
        pin_.dim_constraint_w_ = saved_dw;
        pin_.dim_constraint_h_ = saved_dh;
        pthread_mutex_unlock(&lock_);
        if (old_mt) peer_snap->Connect(&pin_, old_mt.get());
        return (HRESULT)0x88760250u; /* DDERR_INVALIDSURFACETYPE */
    }
    HRESULT WINAPI GetDirectDraw(tt::IUnknown **ppDD) override
    {
        if (!ppDD || !tt_mem_writable(ppDD, sizeof(*ppDD))) return E_POINTER;
        std::shared_ptr<tt::IUnknown> dd;
        pthread_mutex_lock(&lock_);
        dd = ddraw_;
        pthread_mutex_unlock(&lock_);
        *ppDD = dd.get();
        if (dd) dd->AddRef();
        return S_OK;
    }
    HRESULT WINAPI SetDirectDraw(tt::IUnknown *pDD) override
    {
        if (pDD && !tt_probe_com_iface(pDD, 3, true)) return E_POINTER;
        std::shared_ptr<tt::IUnknown> next;
        if (pDD) {
            static const GUID IID_IDirectDraw_l = { 0x6C14DB80, 0xA733, 0x11CE, { 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60 } };
            void *dd1 = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pDD->QueryInterface(IID_IDirectDraw_l, &dd1); }
            if (qhr < 0 || !dd1) return E_NOINTERFACE;
            if (!tt_probe_com_iface(dd1, 3, true)) return E_NOINTERFACE;
            next = make_com_shared((tt::IUnknown *)dd1, false);
        }
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&lock_);
        if (active_samples_ > 0) {
            if (ddraw_.get() == next.get()) {
                pthread_mutex_unlock(&lock_);
                return S_OK;
            }
            pthread_mutex_unlock(&lock_);
            return (HRESULT)0x80040401u; /* MS_E_SAMPLEALLOC */
        }
        old.swap(ddraw_);
        ddraw_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI CreateSample(tt::IUnknown *pSurface, const RECT *pRect, DWORD, IDirectDrawStreamSample_ **ppSample) override
    {
        if (!ppSample || !tt_mem_writable(ppSample, sizeof(*ppSample))) return E_POINTER;
        *ppSample = nullptr;
        if (!pSurface && pRect) return E_INVALIDARG;
        if (pSurface && !tt_probe_com_iface(pSurface, 3, true)) return E_POINTER;
        RECT rc{ 0, 0, 0, 0 };
        bool has_rc = false;
        if (pRect) {
            if (!tt_mem_readable(pRect, sizeof(RECT))) return E_POINTER;
            rc = *pRect;
            has_rc = true;
        }
        tt::IUnknown *surf = nullptr;   /* IDirectDrawSurface, referenced */
        if (!pSurface) {
            std::shared_ptr<tt::IUnknown> dd;
            DDSD2_VMR cur_fmt{};
            bool cur_has_fmt = false;
            LONG pin_w = 0, pin_h = 0;
            pthread_mutex_lock(&lock_);
            dd = ddraw_;
            cur_fmt = fmt_;
            cur_has_fmt = has_fmt_;
            pin_w = pin_.pref_w_;
            pin_h = pin_.pref_h_;
            pthread_mutex_unlock(&lock_);
            if (!dd) {
                typedef HRESULT (WINAPI *ddc_t)(const GUID *, tt::IUnknown **, tt::IUnknown *);
                auto fn = (ddc_t)tt_builtin_lookup("ddraw", "DirectDrawCreate");
                tt::IUnknown *raw_dd = nullptr;
                if (fn && fn(nullptr, &raw_dd, nullptr) >= 0 && raw_dd) {
                    if (reinterpret_cast<IDD7_VMR *>(raw_dd)->SetCooperativeLevel(nullptr, 0x8u /* DDSCL_NORMAL */) >= 0) {
                        dd = make_com_shared(raw_dd, false);
                        pthread_mutex_lock(&lock_);
                        if (!ddraw_) ddraw_ = dd;
                        pthread_mutex_unlock(&lock_);
                    } else {
                        raw_dd->Release();
                    }
                }
            }
            DWORD w = (cur_has_fmt && (cur_fmt.dwFlags & (0x4u | 0x2u)) && cur_fmt.dwWidth)
                          ? cur_fmt.dwWidth : (pin_w > 0 ? (DWORD)pin_w : 100u);
            DWORD h = (cur_has_fmt && (cur_fmt.dwFlags & (0x4u | 0x2u)) && cur_fmt.dwHeight)
                          ? cur_fmt.dwHeight : (pin_h > 0 ? (DWORD)pin_h : 100u);
            if (dd) {
                DDSD2_VMR desc{};
                desc.dwSize = kDdsdV1Size;
                desc.dwFlags = 0x1u /* DDSD_CAPS */ | 0x2u /* DDSD_HEIGHT */ | 0x4u /* DDSD_WIDTH */ | 0x1000u /* DDSD_PIXELFORMAT */;
                desc.dwWidth = w;
                desc.dwHeight = h;
                if (cur_has_fmt && (cur_fmt.dwFlags & 0x1000u /* DDSD_PIXELFORMAT */) && cur_fmt.pf.dwFlags) {
                    desc.pf = cur_fmt.pf;
                    desc.pf.dwSize = sizeof(DDPF_VMR);
                } else {
                    desc.pf.dwSize = sizeof(DDPF_VMR);
                    desc.pf.dwFlags = 0x40u /* DDPF_RGB */;
                    desc.pf.dwRGBBitCount = 32;
                    desc.pf.dwRBitMask = 0x00FF0000u;
                    desc.pf.dwGBitMask = 0x0000FF00u;
                    desc.pf.dwBBitMask = 0x000000FFu;
                }
                desc.caps.dwCaps = 0x40u /* DDSCAPS_OFFSCREENPLAIN */ | 0x800u /* DDSCAPS_SYSTEMMEMORY */;
                auto *dd1 = reinterpret_cast<IDD7_VMR *>(dd.get());
                void *raw_surf = nullptr;
                HRESULT shr = dd1->CreateSurface(&desc, &raw_surf, nullptr);
                if (shr >= 0 && raw_surf)
                    surf = (tt::IUnknown *)raw_surf;
                else
                    return shr < 0 ? shr : E_FAIL;
            } else {
                return E_FAIL;
            }
            if (!has_rc) { rc = { 0, 0, (LONG)w, (LONG)h }; has_rc = true; }
        } else {
            /* frames are copied through IDirectDrawSurface, whichever version the caller passed */
            HRESULT qhr = pSurface->QueryInterface(IID_IDirectDrawSurface_AMS, (void **)&surf);
            if (qhr < 0 || !surf) return qhr < 0 ? qhr : E_NOINTERFACE;
            DDSD2_VMR desc{};
            desc.dwSize = kDdsdV1Size;
            if (reinterpret_cast<IDDSurf_AMS *>(surf)->GetSurfaceDesc(&desc) >= 0) {
                if (!has_rc && desc.dwWidth > 0 && desc.dwHeight > 0) {
                    rc = { 0, 0, (LONG)desc.dwWidth, (LONG)desc.dwHeight };
                    has_rc = true;
                }
                DDSD2_VMR req{};
                req.dwSize = kDdsdV1Size;
                req.dwFlags = 0x1u | 0x2u | 0x4u | 0x1000u;
                req.dwWidth = (has_rc && rc.right > rc.left) ? (DWORD)(rc.right - rc.left) : desc.dwWidth;
                req.dwHeight = (has_rc && rc.bottom > rc.top) ? (DWORD)(rc.bottom - rc.top) : desc.dwHeight;
                req.pf = desc.pf;
                req.pf.dwSize = sizeof(DDPF_VMR);
                req.caps = desc.caps;
                HRESULT sfhr = SetFormat(&req, nullptr);
                if (sfhr < 0) {
                    surf->Release();
                    return sfhr;
                }
            }
        }
        IAMMultiMediaStream_ *mm = ds::weak_addref(&lock_, &parent_mm_, &parent_mm_);
        auto *s = new (std::nothrow) DDStreamSampleImpl(static_cast<IMediaStream_ *>(&ams_), &pin_, mm, reinterpret_cast<IDDSurf_AMS *>(surf), has_rc ? &rc : nullptr, &active_samples_);
        if (mm) mm->Release();   /* the sample holds its own reference */
        surf->Release();
        if (!s) return E_OUTOFMEMORY;
        *ppSample = s;
        return S_OK;
    }
    HRESULT WINAPI GetTimePerFrame(STREAM_TIME_ *pFrameTime) override
    {
        if (!pFrameTime || !tt_mem_writable(pFrameTime, sizeof(*pFrameTime))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        bool conn = (bool)pin_.peer_;
        STREAM_TIME_ ft = frame_time_;
        pthread_mutex_unlock(&lock_);
        if (!conn) return MS_E_NOSTREAM_;
        *pFrameTime = ft;
        return S_OK;
    }
};

HRESULT WINAPI AMDDStreamAMS::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AMDDStreamAMS::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AMDDStreamAMS::Release() { return owner_->Release(); }
HRESULT WINAPI AMDDStreamAMS::GetMultiMediaStream(IMultiMediaStream_ **pp) { return owner_->GetMultiMediaStream(pp); }
HRESULT WINAPI AMDDStreamAMS::GetInformation(GUID *p, STREAM_TYPE_ *t) { return owner_->GetInformation(p, t); }
HRESULT WINAPI AMDDStreamAMS::SetSameFormat(IMediaStream_ *s, DWORD f) { return owner_->SetSameFormat(s, f); }
HRESULT WINAPI AMDDStreamAMS::AllocateSample(DWORD f, IStreamSample_ **pp) { return owner_->AllocateSample(f, pp); }
HRESULT WINAPI AMDDStreamAMS::CreateSharedSample(IStreamSample_ *e, DWORD f, IStreamSample_ **pp) { return owner_->CreateSharedSample(e, f, pp); }
HRESULT WINAPI AMDDStreamAMS::SendEndOfStream(DWORD f) { return owner_->SendEndOfStream(f); }
HRESULT WINAPI AMDDStreamAMS::Initialize(tt::IUnknown *src, DWORD, const GUID &purpose, STREAM_TYPE_ type)
{
    if (!tt_mem_readable(&purpose, sizeof(GUID))) return E_POINTER;
    if (src) {
        owner_->SetDirectDraw(src);
        pthread_mutex_lock(&owner_->lock_);
        owner_->pin_.has_ddraw_ = true;
        pthread_mutex_unlock(&owner_->lock_);
    } else if (purpose == MSPID_PrimaryVideo) {
        typedef HRESULT (WINAPI *ddc_t)(const GUID *, tt::IUnknown **, tt::IUnknown *);
        auto fn = (ddc_t)tt_builtin_lookup("ddraw", "DirectDrawCreate");
        tt::IUnknown *dd = nullptr;
        if (fn && fn(nullptr, &dd, nullptr) >= 0 && dd) {
            if (reinterpret_cast<IDD7_VMR *>(dd)->SetCooperativeLevel(nullptr, 0x8u /* DDSCL_NORMAL */) >= 0) {
                std::shared_ptr<tt::IUnknown> next = make_com_shared(dd, false);
                std::shared_ptr<tt::IUnknown> old;
                pthread_mutex_lock(&owner_->lock_);
                old.swap(owner_->ddraw_);
                owner_->ddraw_.swap(next);
                pthread_mutex_unlock(&owner_->lock_);
            } else {
                dd->Release();
            }
        }
    }
    pthread_mutex_lock(&owner_->lock_);
    owner_->purpose_ = purpose;
    owner_->type_ = type;
    if (type == STREAMTYPE_WRITE_) {
        owner_->pin_.dir_ = PINDIR_OUTPUT;
        owner_->pin_.name_[0] = (WCHAR)'O';
    }
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMDDStreamAMS::SetState(FILTER_STATE st)
{
    owner_->pin_.set_state(st);
    if (st != State_Stopped) owner_->alloc_to_.Commit();
    else owner_->alloc_to_.Decommit();
    return S_OK;
}
HRESULT WINAPI AMDDStreamAMS::JoinAMMultiMediaStream(IAMMultiMediaStream_ *mm)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_mm_ = mm;
    pthread_mutex_unlock(&owner_->lock_);
    ds::weak_drain(&owner_->parent_mm_);
    return S_OK;
}
HRESULT WINAPI AMDDStreamAMS::JoinFilter(IMediaStreamFilter_ *flt)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_flt_ = flt;
    pthread_mutex_unlock(&owner_->lock_);
    ds::weak_drain(&owner_->parent_flt_);
    return S_OK;
}
HRESULT WINAPI AMDDStreamAMS::JoinFilterGraph(IFilterGraph_ *fg)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->parent_fg_ = fg;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}

/* MediaStreamFilter */
class MediaStreamFilterImpl;
class MediaStreamFilterSeeking final : public IMediaSeeking_ {
public:
    MediaStreamFilterImpl *owner_;
    explicit MediaStreamFilterSeeking(MediaStreamFilterImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    IMediaSeeking_ *upstream();
    HRESULT WINAPI GetCapabilities(DWORD *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetCapabilities(c); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI CheckCapabilities(DWORD *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->CheckCapabilities(c); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI IsFormatSupported(const GUID *f) override { if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->IsFormatSupported(f); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI QueryPreferredFormat(GUID *f) override { if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->QueryPreferredFormat(f); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetTimeFormat(GUID *f) override { if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetTimeFormat(f); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI IsUsingTimeFormat(const GUID *f) override { if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->IsUsingTimeFormat(f); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI SetTimeFormat(const GUID *f) override { if (!f || !tt_mem_readable(f, sizeof(*f))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->SetTimeFormat(f); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetDuration(LONGLONG *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetDuration(d); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetStopPosition(LONGLONG *s) override { if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetStopPosition(s); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetCurrentPosition(LONGLONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetCurrentPosition(p); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG s, const GUID *sf) override { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->ConvertTimeFormat(t, tf, s, sf); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI SetPositions(LONGLONG *c, DWORD cf, LONGLONG *s, DWORD sf) override { if (auto *u = upstream()) { HRESULT hr = u->SetPositions(c, cf, s, sf); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetPositions(LONGLONG *c, LONGLONG *s) override { if (auto *u = upstream()) { HRESULT hr = u->GetPositions(c, s); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetAvailable(LONGLONG *e, LONGLONG *l) override { if (auto *u = upstream()) { HRESULT hr = u->GetAvailable(e, l); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI SetRate(double r) override { if (auto *u = upstream()) { HRESULT hr = u->SetRate(r); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetRate(double *r) override { if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetRate(r); u->Release(); return hr; } return E_NOTIMPL; }
    HRESULT WINAPI GetPreroll(LONGLONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; if (auto *u = upstream()) { HRESULT hr = u->GetPreroll(p); u->Release(); return hr; } return E_NOTIMPL; }
};

class MediaStreamFilterImpl final : public tt::AggCom<MediaStreamFilterImpl, IMediaStreamFilter_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t sink_lock_ = PTHREAD_MUTEX_INITIALIZER;
    MediaStreamFilterImpl() { ds::w32_load(); }   /* bug: WaitUntil failed in a program without a filter graph */
    FILTER_STATE state_ = State_Stopped;
    std::shared_ptr<IReferenceClock_> clock_;
    IFilterGraph_ *graph_ = nullptr;
    IMediaEventSink_ *sink_ = nullptr;   /* weak, like graph_ (same pattern as ds::BaseFilter) */
    REFERENCE_TIME start_ = 0;
    int eos_count_ = 0;   /* streams at their end (signed: Flush(TRUE) can decrement below 0) */
    bool seeking_enabled_ = false;
    bool eos_notify_enabled_ = false;
    IAMMediaStream_ *seeking_stream_ = nullptr;   /* non-owning pointer into streams_ */
    WCHAR name_[128] = {};
    std::vector<std::shared_ptr<IAMMediaStream_>> streams_;
    struct Waiter {
        LONG refs_ = 1;
        HANDLE ev = nullptr;
        std::shared_ptr<IReferenceClock_> clock;
        DWORD_PTR cookie = 0;
        bool cancelled = false;
        ~Waiter() { if (ev && ds::w32.CloseHandle) ds::w32.CloseHandle(ev); }
    };
    std::vector<DsRefPtr<Waiter>> waiters_;
    uint64_t cancel_gen_ = 0;
    FilterMiscFlagsTearOff misc_{ this, 1 /* AM_FILTER_MISC_FLAGS_IS_RENDERER */ };
    MediaStreamFilterSeeking seeking_{ this };

    std::vector<DsRefPtr<Waiter>> take_waiters_locked()
    {
        ++cancel_gen_;
        std::vector<DsRefPtr<Waiter>> snap;
        snap.swap(waiters_);
        for (auto &w : snap) w->cancelled = true;
        return snap;
    }
    static void cancel_waiters_unlocked(const std::vector<DsRefPtr<Waiter>> &snap)
    {
        for (const auto &w : snap) {
            if (w->clock && w->cookie) { tt::AppCall ac; w->clock->Unadvise(w->cookie); }
            if (w->ev && ds::w32.SetEvent) ds::w32.SetEvent(w->ev);
        }
    }

    ~MediaStreamFilterImpl()
    {
        inner_addref();   /* an AddRef and Release of the program's streams below do not reach 0 again (bug: deleted twice) */
        cancel_waiters_unlocked(waiters_);
        waiters_.clear();
        for (auto &s : streams_) if (s) s->JoinFilter(nullptr);
        streams_.clear();
        clock_.reset();
        pthread_mutex_destroy(&sink_lock_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IPersist || g == IID_IMediaFilter || g == IID_IBaseFilter || g == IID_IMediaStreamFilter_) {
            AddRef();
            *out = static_cast<IMediaStreamFilter_ *>(this);
            return S_OK;
        }
        if (g == IID_IAMFilterMiscFlags) {
            AddRef();
            *out = static_cast<IAMFilterMiscFlags_ *>(&misc_);
            return S_OK;
        }
        if (g == IID_IMediaSeeking) {
            pthread_mutex_lock(&lock_);
            bool en = seeking_enabled_;
            pthread_mutex_unlock(&lock_);
            if (en) {
                AddRef();
                *out = static_cast<IMediaSeeking_ *>(&seeking_);
                return S_OK;
            }
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetClassID(GUID *clsid) override
    {
        if (!clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
        *clsid = CLSID_MediaStreamFilter;
        return S_OK;
    }
    /* EC_COMPLETE once every stream has ended (the graph's end-of-stream event for IMultiMediaStream) */
    void send_complete()
    {
        IMediaEventSink_ *s = ds::weak_addref(&sink_lock_, &sink_, &sink_);
        if (!s) return;
        tt::CallRefs refs;
        refs.hold(s);
        tt::AppCall app;
        s->Notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
    }
    HRESULT WINAPI Stop() override
    {
        std::vector<std::shared_ptr<IAMMediaStream_>> ssnap;
        std::vector<DsRefPtr<Waiter>> snap;
        pthread_mutex_lock(&lock_);
        if (state_ != State_Stopped) {
            ssnap = streams_;
            eos_count_ = 0;
            state_ = State_Stopped;
        }
        snap = take_waiters_locked();
        pthread_mutex_unlock(&lock_);
        for (auto &s : ssnap) s->SetState(State_Stopped);
        cancel_waiters_unlocked(snap);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        std::vector<std::shared_ptr<IAMMediaStream_>> ssnap;
        pthread_mutex_lock(&lock_);
        if (state_ != State_Paused) {
            ssnap = streams_;
            state_ = State_Paused;
        }
        pthread_mutex_unlock(&lock_);
        for (auto &s : ssnap) s->SetState(State_Paused);
        return S_OK;
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        std::vector<std::shared_ptr<IAMMediaStream_>> ssnap;
        pthread_mutex_lock(&lock_);
        bool was_running = state_ == State_Running;
        start_ = start;
        if (!was_running) {
            ssnap = streams_;
            state_ = State_Running;
        }
        bool complete = eos_notify_enabled_ && !was_running && !streams_.empty() && eos_count_ == (int)streams_.size();
        pthread_mutex_unlock(&lock_);
        for (auto &s : ssnap) s->SetState(State_Running);
        if (complete) send_complete();
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD, FILTER_STATE *st) override
    {
        return locked_poke_field(lock_, state_, st);
    }
    HRESULT WINAPI SetSyncSource(IReferenceClock_ *c) override
    {
        if (c && !tt_probe_com_iface(c, 3, true)) return E_POINTER;
        std::shared_ptr<IReferenceClock_> next = make_com_shared(c);
        std::shared_ptr<IReferenceClock_> old;
        pthread_mutex_lock(&lock_);
        old.swap(clock_);
        clock_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetSyncSource(IReferenceClock_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
        std::shared_ptr<IReferenceClock_> clk;
        pthread_mutex_lock(&lock_);
        clk = clock_;
        pthread_mutex_unlock(&lock_);
        *c = clk.get();
        if (clk) clk->AddRef();
        return S_OK;
    }
    class AMStreamEnumPins final : public tt::Com<AMStreamEnumPins, IEnumPins_> {
    public:
        std::vector<std::shared_ptr<IPin_>> pins_;
        size_t pos_ = 0;
        AMStreamEnumPins(std::vector<std::shared_ptr<IPin_>> p, size_t pos = 0) : pins_(std::move(p)), pos_(pos) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!probe_qi_args(iid, out, &g)) return E_POINTER;
            if (g == IID_IUnknown || g == IID_IEnumPins) { AddRef(); *out = static_cast<IEnumPins_ *>(this); return S_OK; }
            return E_NOINTERFACE;
        }
        HRESULT WINAPI Next(ULONG n, IPin_ **out, ULONG *got) override
        {
            if (got) { if (!tt_mem_writable(got, sizeof(*got))) return E_POINTER; *got = 0; }
            if (!out) return E_POINTER;
            if (n > 1 && !got) return E_POINTER;
            if (n > SIZE_MAX / sizeof(*out) || (n && !tt_mem_writable(out, (size_t)n * sizeof(*out)))) return E_POINTER;
            ULONG k = 0;
            while (k < n && pos_ < pins_.size()) {
                IPin_ *p = pins_[pos_++].get();
                if (p) p->AddRef();
                out[k++] = p;
            }
            if (got) *got = k;
            return k == n ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG n) override
        {
            size_t rem = pins_.size() - pos_;
            if ((size_t)n <= rem) {
                pos_ += (size_t)n;
                return S_OK;
            }
            pos_ = pins_.size();
            return S_FALSE;
        }
        HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumPins_ **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = new (std::nothrow) AMStreamEnumPins(pins_, pos_);
            return *out ? S_OK : E_OUTOFMEMORY;
        }
    };
    HRESULT WINAPI EnumPins(IEnumPins_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        std::vector<std::shared_ptr<IAMMediaStream_>> snap;
        pthread_mutex_lock(&lock_);
        snap = streams_;
        pthread_mutex_unlock(&lock_);
        std::vector<std::shared_ptr<IPin_>> pins;
        for (auto &s : snap) {
            IPin_ *p = nullptr;
            if (s && s->QueryInterface(IID_IPin, (void **)&p) >= 0 && p)
                pins.push_back(make_com_shared(p, false));
        }
        *out = new (std::nothrow) AMStreamEnumPins(std::move(pins));
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI FindPin(const WCHAR *id, IPin_ **pin) override
    {
        if (!pin || !tt_mem_writable(pin, sizeof(*pin))) return E_POINTER;
        *pin = nullptr;
        std::u16string want;
        if (!id || !safe_read_wstr(id, 128, &want)) return E_POINTER;
        std::vector<std::shared_ptr<IAMMediaStream_>> snap;
        pthread_mutex_lock(&lock_);
        snap = streams_;
        pthread_mutex_unlock(&lock_);
        for (auto &s : snap) {
            IPin_ *p = nullptr;
            if (s && s->QueryInterface(IID_IPin, (void **)&p) >= 0 && p) {
                WCHAR *pid = nullptr;
                bool match = (p->QueryId(&pid) >= 0 && pid && ds::weq(pid, (const WCHAR *)want.c_str()));
                if (pid) tt_CoTaskMemFree(pid);
                if (match) { *pin = p; return S_OK; }
                p->Release();
            }
        }
        return VFW_E_NOT_FOUND;
    }
    HRESULT WINAPI QueryFilterInfo(FILTER_INFO *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        WCHAR nm[128];
        tt::UnwindUndo u(nullptr, ds::weak_pin_undo, true);
        IFilterGraph_ *g = nullptr;
        ds::WeakStripe *st = nullptr;
        {
            tt::ScopedLock l(lock_);
            ds::wcopy(nm, 128, name_);
            g = graph_;
            if (g) st = ds::weak_pin_enter(&graph_, u);
        }
        if (g && !st) { info->achName[0] = 0; info->pGraph = nullptr; return E_OUTOFMEMORY; }
        if (g) {
            { tt::AppCall app; g->AddRef(); }
            ds::weak_pin_leave(st, u);
        }
        ds::wcopy(info->achName, 128, nm);
        info->pGraph = g;
        return S_OK;
    }
    HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *g, const WCHAR *n) override
    {
        std::u16string s;
        if (n && !safe_read_wstr(n, 128, &s)) return E_POINTER;
        IMediaEventSink_ *sink = nullptr;
        if (g) {
            if (!tt_probe_com_iface(g, 3, true)) return E_INVALIDARG;
            tt::AppCall app;
            if (g->QueryInterface(IID_IMediaEventSink, (void **)&sink) < 0) sink = nullptr;
            else if (sink && !tt_probe_com_iface(sink, 4, true)) { tt::com_release_safe(sink); sink = nullptr; }
        }
        bool had_prev = false, had_prev_sink = false;
        pthread_mutex_lock(&lock_);
        had_prev = (graph_ != nullptr && graph_ != g);
        graph_ = g;
        pthread_mutex_lock(&sink_lock_);
        had_prev_sink = (sink_ != nullptr && sink_ != sink);
        sink_ = sink;
        pthread_mutex_unlock(&sink_lock_);
        name_[0] = 0;
        pthread_mutex_unlock(&lock_);
        if (had_prev) ds::weak_drain(&graph_);
        if (had_prev_sink) ds::weak_drain(&sink_);
        if (sink) { tt::AppCall app; sink->Release(); }   /* weak, like graph_ */
        return S_OK;
    }
    HRESULT WINAPI QueryVendorInfo(WCHAR **info) override
    {
        if (info && tt_mem_writable(info, sizeof(*info))) *info = nullptr;
        return E_NOTIMPL;
    }

    HRESULT WINAPI AddMediaStream(IAMMediaStream_ *pAMMediaStream) override
    {
        if (!tt_probe_com_slots(pAMMediaStream, { 12 })) return E_POINTER;
        std::shared_ptr<IAMMediaStream_> sp = make_com_shared(pAMMediaStream);
        pthread_mutex_lock(&lock_);
        streams_.push_back(sp);
        pthread_mutex_unlock(&lock_);
        { tt::AppCall app; sp->JoinFilter(this); }
        return S_OK;
    }
    HRESULT WINAPI GetMediaStream(const GUID &idPurpose, IMediaStream_ **ppMediaStream) override
    {
        if (!ppMediaStream || !tt_mem_writable(ppMediaStream, sizeof(*ppMediaStream))) return E_POINTER;
        *ppMediaStream = nullptr;
        if (!tt_mem_readable(&idPurpose, sizeof(GUID))) return MS_E_NOSTREAM_;
        GUID want{};
        memcpy(&want, &idPurpose, sizeof(GUID));
        std::vector<std::shared_ptr<IAMMediaStream_>> snap;
        pthread_mutex_lock(&lock_);
        snap = streams_;
        pthread_mutex_unlock(&lock_);
        for (auto &s : snap) {
            GUID p{};
            if (s->GetInformation(&p, nullptr) >= 0 && p == want) {
                return s->QueryInterface(IID_IMediaStream_, (void **)ppMediaStream);
            }
        }
        return MS_E_NOSTREAM_;
    }
    HRESULT WINAPI EnumMediaStreams(LONG Index, IMediaStream_ **ppMediaStream) override
    {
        if (ppMediaStream) {
            if (!tt_mem_writable(ppMediaStream, sizeof(*ppMediaStream))) return E_POINTER;
            *ppMediaStream = nullptr;
        }
        if (Index < 0) return E_INVALIDARG;
        std::shared_ptr<IAMMediaStream_> s;
        pthread_mutex_lock(&lock_);
        if ((size_t)Index >= streams_.size()) {
            pthread_mutex_unlock(&lock_);
            return S_FALSE;
        }
        s = streams_[(size_t)Index];
        pthread_mutex_unlock(&lock_);
        if (!ppMediaStream) return E_POINTER;
        return s->QueryInterface(IID_IMediaStream_, (void **)ppMediaStream);
    }
    HRESULT WINAPI SupportSeeking(BOOL) override
    {
        std::vector<std::shared_ptr<IAMMediaStream_>> snap;
        pthread_mutex_lock(&lock_);
        if (seeking_enabled_) {
            pthread_mutex_unlock(&lock_);
            return (HRESULT)0x800704DFu; /* HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED) */
        }
        snap = streams_;
        pthread_mutex_unlock(&lock_);
        IAMMediaStream_ *found = nullptr;
        for (auto &s : snap) {
            IPin_ *pin = nullptr;
            if (s && s->QueryInterface(IID_IPin, (void **)&pin) >= 0 && pin) {
                IPin_ *peer = nullptr;
                HRESULT chr = pin->ConnectedTo(&peer);
                pin->Release();
                if (chr >= 0 && peer) {
                    IMediaSeeking_ *ms = nullptr;
                    HRESULT qhr = peer->QueryInterface(IID_IMediaSeeking, (void **)&ms);
                    peer->Release();
                    if (qhr >= 0 && ms) {
                        LONGLONG dur = 0;
                        HRESULT dhr = ms->GetDuration(&dur);
                        ms->Release();
                        if (dhr >= 0) {
                            found = s.get();
                            break;
                        }
                    }
                }
            }
        }
        if (!found) return E_NOINTERFACE;
        pthread_mutex_lock(&lock_);
        if (seeking_enabled_) {
            pthread_mutex_unlock(&lock_);
            return (HRESULT)0x800704DFu;
        }
        seeking_stream_ = found;
        seeking_enabled_ = true;
        eos_notify_enabled_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI ReferenceTimeToStreamTime(REFERENCE_TIME *pTime) override
    {
        pthread_mutex_lock(&lock_);
        bool has_clk = (bool)clock_;
        REFERENCE_TIME st = start_;
        pthread_mutex_unlock(&lock_);
        if (!has_clk) return S_FALSE;
        if (!pTime || !tt_mem_writable(pTime, sizeof(*pTime))) return E_POINTER;
        *pTime -= st;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentStreamTime(REFERENCE_TIME *pCurrentStreamTime) override
    {
        if (!pCurrentStreamTime || !tt_mem_writable(pCurrentStreamTime, sizeof(*pCurrentStreamTime))) return E_POINTER;
        std::shared_ptr<IReferenceClock_> c;
        REFERENCE_TIME st = 0;
        pthread_mutex_lock(&lock_);
        c = clock_;
        st = start_;
        bool running = state_ == State_Running;
        pthread_mutex_unlock(&lock_);
        if (!c || !running) { *pCurrentStreamTime = 0; return S_FALSE; }
        if (!tt_probe_com_slots(c.get(), { 3 })) return E_POINTER;
        REFERENCE_TIME now = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall ac; hr = c->GetTime(&now); }
        if (hr < 0) return hr;
        *pCurrentStreamTime = now - st;
        return S_OK;
    }
    HRESULT WINAPI WaitUntil(REFERENCE_TIME wait_time) override
    {
        std::shared_ptr<IReferenceClock_> c;
        REFERENCE_TIME offset = 0;
        uint64_t gen = 0;
        pthread_mutex_lock(&lock_);
        c = clock_;
        offset = start_;
        gen = cancel_gen_;
        pthread_mutex_unlock(&lock_);
        if (!c || !ds::w32.CreateEventW || !ds::w32.WaitForSingleObject) return E_FAIL;
        HANDLE ev = ds::w32.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ev) return E_OUTOFMEMORY;
        DsRefPtr<Waiter> w(new (std::nothrow) Waiter());
        if (!w) {
            if (ds::w32.CloseHandle) ds::w32.CloseHandle(ev);
            return E_OUTOFMEMORY;
        }
        w->ev = ev;
        w->clock = c;
        DWORD_PTR cookie = 0;
        HRESULT hr;
        { tt::AppCall ac; hr = c->AdviseTime(wait_time, offset, ev, &cookie); }
        if (hr < 0) return hr;
        w->cookie = cookie;
        bool raced = false;
        pthread_mutex_lock(&lock_);
        if (cancel_gen_ != gen) raced = true;
        else waiters_.push_back(w);
        pthread_mutex_unlock(&lock_);
        if (raced) {
            { tt::AppCall ac; c->Unadvise(cookie); }
            return S_FALSE;
        }
        ds::w32.WaitForSingleObject(ev, 0xFFFFFFFFu);
        pthread_mutex_lock(&lock_);
        waiters_.erase(std::remove(waiters_.begin(), waiters_.end(), w), waiters_.end());
        bool cancelled = w->cancelled;
        pthread_mutex_unlock(&lock_);
        return cancelled ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Flush(BOOL cancel_eos) override
    {
        std::vector<DsRefPtr<Waiter>> snap;
        pthread_mutex_lock(&lock_);
        if (cancel_eos) --eos_count_;
        snap = take_waiters_locked();
        pthread_mutex_unlock(&lock_);
        cancel_waiters_unlocked(snap);
        return S_OK;
    }
    HRESULT WINAPI EndOfStream() override
    {
        pthread_mutex_lock(&lock_);
        ++eos_count_;
        bool complete = eos_notify_enabled_ && state_ == State_Running && eos_count_ == (int)streams_.size();
        pthread_mutex_unlock(&lock_);
        if (complete) send_complete();
        return S_OK;
    }
};

HRESULT WINAPI MediaStreamFilterSeeking::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI MediaStreamFilterSeeking::AddRef() { return owner_->AddRef(); }
ULONG WINAPI MediaStreamFilterSeeking::Release() { return owner_->Release(); }
IMediaSeeking_ *MediaStreamFilterSeeking::upstream()
{
    std::shared_ptr<IAMMediaStream_> s;
    pthread_mutex_lock(&owner_->lock_);
    for (auto &cand : owner_->streams_) {
        if (cand.get() == owner_->seeking_stream_) { s = cand; break; }
    }
    pthread_mutex_unlock(&owner_->lock_);
    if (!s) return nullptr;
    IPin_ *pin = nullptr;
    if (s->QueryInterface(IID_IPin, (void **)&pin) >= 0 && pin) {
        IPin_ *peer = nullptr;
        HRESULT chr = pin->ConnectedTo(&peer);
        pin->Release();
        if (chr >= 0 && peer) {
            IMediaSeeking_ *ms = nullptr;
            HRESULT qhr = peer->QueryInterface(IID_IMediaSeeking, (void **)&ms);
            peer->Release();
            if (qhr >= 0 && ms) return ms;
        }
    }
    return nullptr;
}

/* AMMultiMediaStream */
class AMMultiMediaStreamImpl;
class AMMultiMediaStreamDSS final : public IDirectShowStream_ {
public:
    AMMultiMediaStreamImpl *owner_;
    explicit AMMultiMediaStreamDSS(AMMultiMediaStreamImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    DS_DISPATCH_STUBS
    HRESULT WINAPI get_FileName(BSTR *pVal) override;
    HRESULT WINAPI put_FileName(BSTR newVal) override;
    HRESULT WINAPI get_Video(DWORD *pVal) override;
    HRESULT WINAPI put_Video(DWORD newVal) override;
    HRESULT WINAPI get_Audio(DWORD *pVal) override;
    HRESULT WINAPI put_Audio(DWORD newVal) override;
};

class AMMultiMediaStreamImpl final : public tt::AggCom<AMMultiMediaStreamImpl, IAMMultiMediaStream_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    STREAM_TYPE_ type_ = STREAMTYPE_READ_;
    STREAM_STATE_ state_ = STREAMSTATE_STOP_;
    DWORD flags_ = 0;
    bool initialized_ = false;
    std::shared_ptr<IGraphBuilder_> graph_;
    std::shared_ptr<IMediaControl_> graph_mc_;
    std::shared_ptr<IMediaEventEx_> graph_me_;
    std::shared_ptr<MediaStreamFilterImpl> filter_;
    std::shared_ptr<IBaseFilter_> filter_bf_;
    std::u16string filename_;
    DWORD video_state_ = 0, audio_state_ = 0;
    HANDLE eos_event_ = nullptr;   /* the graph's */
    AMMultiMediaStreamDSS dss_{ this };

    ~AMMultiMediaStreamImpl()
    {
        inner_addref();   /* as in ~MediaStreamFilterImpl */
        if (filter_) {
            std::vector<std::shared_ptr<IAMMediaStream_>> snap;
            pthread_mutex_lock(&filter_->lock_);
            snap = filter_->streams_;
            pthread_mutex_unlock(&filter_->lock_);
            for (auto &s : snap) {
                if (s) {
                    s->JoinAMMultiMediaStream(nullptr);
                    s->JoinFilterGraph(nullptr);
                }
            }
        }
        filter_bf_.reset();
        filter_.reset();
        graph_me_.reset();
        graph_mc_.reset();
        graph_.reset();
        pthread_mutex_destroy(&lock_);
    }
    /* the graph's event handle, which then is signalled at the end of the streams only (EC_COMPLETE) */
    static HANDLE graph_eos_event(IGraphBuilder_ *g)
    {
        IMediaEventEx_ *me = nullptr;
        OAEVENT h = 0;
        if (g->QueryInterface(IID_IMediaEventEx, (void **)&me) >= 0 && me) {
            if (me->GetEventHandle(&h) >= 0) me->SetNotifyFlags(1 /* AM_MEDIAEVENT_NONOTIFY */);
            me->Release();
        }
        return (HANDLE)h;
    }
    static void qi_graph_helpers(IGraphBuilder_ *g, std::shared_ptr<IMediaControl_> *out_mc,
                                 std::shared_ptr<IMediaEventEx_> *out_me)
    {
        IMediaControl_ *mc = nullptr;
        if (g->QueryInterface(IID_IMediaControl, (void **)&mc) >= 0 && mc)
            *out_mc = make_com_shared(mc, false);
        IMediaEventEx_ *me = nullptr;
        if (g->QueryInterface(IID_IMediaEventEx, (void **)&me) >= 0 && me)
            *out_me = make_com_shared(me, false);
    }
    HRESULT ensure_filter(std::shared_ptr<MediaStreamFilterImpl> *out_f)
    {
        std::shared_ptr<MediaStreamFilterImpl> f;
        pthread_mutex_lock(&lock_);
        f = filter_;
        pthread_mutex_unlock(&lock_);
        if (!f) {
            MediaStreamFilterImpl *raw_flt = new (std::nothrow) MediaStreamFilterImpl();
            if (!raw_flt) return E_OUTOFMEMORY;
            std::shared_ptr<MediaStreamFilterImpl> created = make_com_shared(raw_flt, false);
            IBaseFilter_ *bf = nullptr;
            raw_flt->QueryInterface(IID_IBaseFilter, (void **)&bf);
            std::shared_ptr<IBaseFilter_> created_bf = make_com_shared(bf, false);
            pthread_mutex_lock(&lock_);
            if (!filter_) {
                filter_ = created;
                filter_bf_ = created_bf;
            }
            f = filter_;
            pthread_mutex_unlock(&lock_);
        }
        if (out_f) *out_f = std::move(f);
        return S_OK;
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IMultiMediaStream_ || g == IID_IAMMultiMediaStream_) {
            AddRef();
            *out = static_cast<IAMMultiMediaStream_ *>(this);
            return S_OK;
        }
        if (g == IID_IDirectShowStream_) {
            AddRef();
            *out = static_cast<IDirectShowStream_ *>(&dss_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetInformation(DWORD *pdwFlags, STREAM_TYPE_ *pStreamType) override
    {
        if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(*pdwFlags))) return E_POINTER;
        if (pStreamType && !tt_mem_writable(pStreamType, sizeof(*pStreamType))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        DWORD f = flags_;
        STREAM_TYPE_ t = type_;
        pthread_mutex_unlock(&lock_);
        if (pdwFlags) *pdwFlags = f;
        if (pStreamType) *pStreamType = t;
        return S_OK;
    }
    HRESULT WINAPI GetMediaStream(const GUID &idPurpose, IMediaStream_ **ppMediaStream) override
    {
        if (!ppMediaStream || !tt_mem_writable(ppMediaStream, sizeof(*ppMediaStream))) return E_POINTER;
        *ppMediaStream = nullptr;
        std::shared_ptr<MediaStreamFilterImpl> f;
        pthread_mutex_lock(&lock_);
        f = filter_;
        pthread_mutex_unlock(&lock_);
        if (!f) return MS_E_NOSTREAM_;
        return f->GetMediaStream(idPurpose, ppMediaStream);
    }
    HRESULT WINAPI EnumMediaStreams(LONG Index, IMediaStream_ **ppMediaStream) override
    {
        if (ppMediaStream) {
            if (!tt_mem_writable(ppMediaStream, sizeof(*ppMediaStream))) return E_POINTER;
            *ppMediaStream = nullptr;
        }
        if (Index < 0) return E_INVALIDARG;
        std::shared_ptr<MediaStreamFilterImpl> f;
        pthread_mutex_lock(&lock_);
        f = filter_;
        pthread_mutex_unlock(&lock_);
        if (!f) return S_FALSE;
        return f->EnumMediaStreams(Index, ppMediaStream);
    }
    HRESULT WINAPI GetState(STREAM_STATE_ *pCurrentState) override
    {
        return locked_poke_field(lock_, state_, pCurrentState);
    }
    HRESULT WINAPI SetState(STREAM_STATE_ NewState) override
    {
        if (NewState != STREAMSTATE_STOP_ && NewState != STREAMSTATE_RUN_) return E_INVALIDARG;
        std::shared_ptr<IGraphBuilder_> g;
        pthread_mutex_lock(&lock_);
        g = graph_;
        if (!g) {
            state_ = NewState;
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        pthread_mutex_unlock(&lock_);
        IMediaControl_ *mc = nullptr;
        HRESULT hr = g->QueryInterface(IID_IMediaControl, (void **)&mc);
        if (hr < 0 || !mc) return hr < 0 ? hr : E_NOINTERFACE;
        if (NewState == STREAMSTATE_RUN_) {
            hr = mc->Run();
            if (hr >= 0) {
                OAFilterState fs = 0;
                mc->GetState(0xFFFFFFFFu, &fs);
                pthread_mutex_lock(&lock_);
                state_ = STREAMSTATE_RUN_;
                pthread_mutex_unlock(&lock_);
                hr = S_OK;
            }
        } else {
            hr = mc->Stop();
            if (hr == S_OK) {
                pthread_mutex_lock(&lock_);
                state_ = STREAMSTATE_STOP_;
                pthread_mutex_unlock(&lock_);
            }
        }
        mc->Release();
        return hr;
    }
    HRESULT WINAPI GetTime(STREAM_TIME_ *pCurrentTime) override
    {
        if (!pCurrentTime || !tt_mem_writable(pCurrentTime, sizeof(*pCurrentTime))) return E_POINTER;
        std::shared_ptr<MediaStreamFilterImpl> f;
        pthread_mutex_lock(&lock_);
        f = filter_;
        pthread_mutex_unlock(&lock_);
        if (!f) { *pCurrentTime = 0; return S_FALSE; }
        return f->GetCurrentStreamTime(pCurrentTime);
    }
    HRESULT WINAPI GetDuration(STREAM_TIME_ *pDuration) override
    {
        if (!pDuration || !tt_mem_writable(pDuration, sizeof(*pDuration))) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> g;
        pthread_mutex_lock(&lock_);
        g = graph_;
        pthread_mutex_unlock(&lock_);
        if (!g) return E_NOINTERFACE;
        IMediaSeeking_ *ms = nullptr;
        HRESULT hr = g->QueryInterface(IID_IMediaSeeking, (void **)&ms);
        if (hr < 0 || !ms) return E_NOINTERFACE;
        hr = ms->GetDuration(pDuration);
        ms->Release();
        if (hr < 0) { *pDuration = 0; return S_FALSE; }
        return S_OK;
    }
    HRESULT WINAPI Seek(STREAM_TIME_ SeekTime) override
    {
        std::shared_ptr<IGraphBuilder_> g;
        STREAM_TYPE_ t;
        pthread_mutex_lock(&lock_);
        t = type_;
        g = graph_;
        pthread_mutex_unlock(&lock_);
        if (t == STREAMTYPE_WRITE_) return MS_E_INVALIDSTREAMTYPE_;
        if (!g) return MS_E_NOSEEKING_;
        IMediaSeeking_ *ms = nullptr;
        HRESULT hr = g->QueryInterface(IID_IMediaSeeking, (void **)&ms);
        if (hr < 0 || !ms) return MS_E_NOSEEKING_;
        LONGLONG pos = SeekTime, st = 0;
        hr = ms->SetPositions(&pos, AM_SEEKING_AbsolutePositioning, &st, AM_SEEKING_NoPositioning);
        ms->Release();
        return hr >= 0 ? S_OK : MS_E_NOSEEKING_;
    }
    HRESULT WINAPI GetEndOfStreamEventHandle(HANDLE *phEOS) override
    {
        return locked_poke_field(lock_, eos_event_, phEOS);
    }

    HRESULT WINAPI Initialize(STREAM_TYPE_ StreamType, DWORD dwFlags, IGraphBuilder_ *pFilterGraph) override
    {
        if (StreamType != STREAMTYPE_READ_ && StreamType != STREAMTYPE_WRITE_ && StreamType != STREAMTYPE_TRANSFORM_)
            return E_INVALIDARG;
        if (pFilterGraph && !tt_probe_com_iface(pFilterGraph, 3, true)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (initialized_) {
            if (StreamType != type_ || (pFilterGraph && graph_)) {
                pthread_mutex_unlock(&lock_);
                return E_INVALIDARG;
            }
        }
        if (!pFilterGraph) {
            type_ = StreamType;
            flags_ = dwFlags;
            initialized_ = true;
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        if (graph_) {
            pthread_mutex_unlock(&lock_);
            return E_INVALIDARG;
        }
        pthread_mutex_unlock(&lock_);

        std::shared_ptr<MediaStreamFilterImpl> flt;
        HRESULT ehr = ensure_filter(&flt);
        if (ehr < 0) return ehr;
        std::shared_ptr<IGraphBuilder_> g = make_com_shared(pFilterGraph);
        std::shared_ptr<IMediaControl_> mc;
        std::shared_ptr<IMediaEventEx_> me;
        qi_graph_helpers(g.get(), &mc, &me);
        g->AddFilter(flt.get(), DSW("MediaStreamFilter"));
        HANDLE ev = graph_eos_event(g.get());

        pthread_mutex_lock(&lock_);
        graph_.swap(g);
        graph_mc_.swap(mc);
        graph_me_.swap(me);
        eos_event_ = ev;
        type_ = StreamType;
        flags_ = dwFlags;
        initialized_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetFilterGraph(IGraphBuilder_ **ppGraphBuilder) override
    {
        if (!ppGraphBuilder || !tt_mem_writable(ppGraphBuilder, sizeof(*ppGraphBuilder))) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> g;
        pthread_mutex_lock(&lock_);
        g = graph_;
        pthread_mutex_unlock(&lock_);
        *ppGraphBuilder = g.get();
        if (g) g->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetFilter(IMediaStreamFilter_ **ppFilter) override
    {
        if (!ppFilter || !tt_mem_writable(ppFilter, sizeof(*ppFilter))) return E_POINTER;
        *ppFilter = nullptr;
        std::shared_ptr<MediaStreamFilterImpl> f;
        HRESULT hr = ensure_filter(&f);
        if (hr < 0) return hr;
        *ppFilter = f.get();
        if (f) f->AddRef();
        return S_OK;
    }
    HRESULT ensure_graph_and_filter(std::shared_ptr<IGraphBuilder_> *out_g, std::shared_ptr<MediaStreamFilterImpl> *out_f)
    {
        std::shared_ptr<MediaStreamFilterImpl> f;
        HRESULT ehr = ensure_filter(&f);
        if (ehr < 0) return ehr;
        std::shared_ptr<IGraphBuilder_> g;
        pthread_mutex_lock(&lock_);
        g = graph_;
        pthread_mutex_unlock(&lock_);
        bool added_to_graph = false;
        if (!g) {
            IGraphBuilder_ *raw = nullptr;
            HRESULT hr = co_create_helper(CLSID_FilterGraph, IID_IGraphBuilder, (void **)&raw);
            if (hr < 0) return hr;
            std::shared_ptr<IGraphBuilder_> created = make_com_shared(raw, false);
            std::shared_ptr<IMediaControl_> mc;
            std::shared_ptr<IMediaEventEx_> me;
            qi_graph_helpers(raw, &mc, &me);
            HANDLE ev = graph_eos_event(raw);
            pthread_mutex_lock(&lock_);
            if (!graph_) {
                graph_ = created;
                graph_mc_ = mc;
                graph_me_ = me;
                eos_event_ = ev;
                added_to_graph = true;
            }
            g = graph_;
            pthread_mutex_unlock(&lock_);
        }
        if (added_to_graph && g && f) {
            FILTER_INFO fi{};
            if (f->QueryFilterInfo(&fi) >= 0) {
                if (fi.pGraph) fi.pGraph->Release();
                else g->AddFilter(f.get(), DSW("MediaStreamFilter"));
            }
        }
        if (out_g) *out_g = std::move(g);
        if (out_f) *out_f = std::move(f);
        return S_OK;
    }

    HRESULT WINAPI AddMediaStream(tt::IUnknown *pStreamObject, const GUID *PurposeId, DWORD dwFlags, IMediaStream_ **ppNewStream) override
    {
        if (ppNewStream) {
            if (!tt_mem_writable(ppNewStream, sizeof(*ppNewStream))) return E_POINTER;
            *ppNewStream = nullptr;
        }
        if (pStreamObject && !tt_probe_com_iface(pStreamObject, 3, true)) return E_POINTER;
        if (!PurposeId || !tt_mem_readable(PurposeId, sizeof(GUID))) return E_POINTER;
        GUID purpose{};
        memcpy(&purpose, PurposeId, sizeof(GUID));
        if (dwFlags & 1u /* AMMSF_ADDDEFAULTRENDERER */) {
            if (ppNewStream) return E_INVALIDARG;
            if (purpose != MSPID_PrimaryAudio) return MS_E_PURPOSEID_;
            std::shared_ptr<IGraphBuilder_> g;
            std::shared_ptr<MediaStreamFilterImpl> flt;
            HRESULT ehr = ensure_graph_and_filter(&g, &flt);
            if (ehr < 0) return ehr;
            IBaseFilter_ *dsr = nullptr;
            HRESULT chr = co_create_helper(CLSID_DSoundRender, IID_IBaseFilter, (void **)&dsr);
            if (chr < 0 || !dsr) return chr < 0 ? chr : E_FAIL;
            HRESULT ahr = g->AddFilter(dsr, nullptr);
            dsr->Release();
            return ahr;
        }

        /* Reject duplicate purpose IDs (MS_E_PURPOSEID). */
        {
            std::shared_ptr<MediaStreamFilterImpl> cur_f;
            pthread_mutex_lock(&lock_);
            cur_f = filter_;
            pthread_mutex_unlock(&lock_);
            if (cur_f) {
                IMediaStream_ *dup = nullptr;
                if (cur_f->GetMediaStream(purpose, &dup) >= 0 && dup) {
                    dup->Release();
                    return MS_E_PURPOSEID_;
                }
            }
        }

        IAMMediaStream_ *raw_ams = nullptr;
        bool created_by_us = false;
        if (purpose == MSPID_PrimaryVideo) {
            auto *s = new (std::nothrow) AMDirectDrawStreamImpl();
            if (!s) return E_OUTOFMEMORY;
            s->QueryInterface(IID_IAMMediaStream_, (void **)&raw_ams);
            s->Release();
            created_by_us = true;
        } else if (purpose == MSPID_PrimaryAudio) {
            auto *s = new (std::nothrow) AMAudioStreamImpl();
            if (!s) return E_OUTOFMEMORY;
            s->QueryInterface(IID_IAMMediaStream_, (void **)&raw_ams);
            s->Release();
            created_by_us = true;
        } else if (pStreamObject) {
            if (pStreamObject->QueryInterface(IID_IAMMediaStream_, (void **)&raw_ams) < 0 || !raw_ams)
                return MS_E_PURPOSEID_;
            GUID sp{};
            if (raw_ams->GetInformation(&sp, nullptr) < 0 || sp != purpose) {
                raw_ams->Release();
                return MS_E_PURPOSEID_;
            }
        } else {
            return MS_E_PURPOSEID_;
        }
        if (!raw_ams) return E_OUTOFMEMORY;
        std::shared_ptr<IAMMediaStream_> ams = make_com_shared(raw_ams, false);

        std::shared_ptr<IGraphBuilder_> g;
        std::shared_ptr<MediaStreamFilterImpl> flt;
        HRESULT ehr = ensure_graph_and_filter(&g, &flt);
        if (ehr < 0) return ehr;

        STREAM_TYPE_ cur_type;
        pthread_mutex_lock(&lock_);
        cur_type = type_;
        pthread_mutex_unlock(&lock_);

        if (created_by_us) ams->Initialize(pStreamObject, dwFlags, purpose, cur_type);
        ams->JoinAMMultiMediaStream(this);
        if (flt) flt->AddMediaStream(ams.get());
        if (g) ams->JoinFilterGraph(g.get());
        if (ppNewStream) return ams->QueryInterface(IID_IMediaStream_, (void **)ppNewStream);
        return S_OK;
    }
    static bool graph_has_unconnected_input(IGraphBuilder_ *g)
    {
        IEnumFilters_ *ef = nullptr;
        if (g->EnumFilters(&ef) < 0 || !ef) return false;
        bool found = false;
        IBaseFilter_ *f = nullptr;
        while (!found && ef->Next(1, &f, nullptr) == S_OK && f) {
            IEnumPins_ *ep = nullptr;
            if (f->EnumPins(&ep) >= 0 && ep) {
                IPin_ *p = nullptr;
                while (!found && ep->Next(1, &p, nullptr) == S_OK && p) {
                    PIN_DIRECTION dir = PINDIR_OUTPUT;
                    if (p->QueryDirection(&dir) >= 0 && dir == PINDIR_INPUT) {
                        IPin_ *peer = nullptr;
                        HRESULT chr = p->ConnectedTo(&peer);
                        if (chr < 0 || !peer) found = true;
                        if (chr >= 0 && peer) peer->Release();
                    }
                    p->Release();
                }
                ep->Release();
            }
            f->Release();
        }
        ef->Release();
        return found;
    }
    HRESULT WINAPI OpenFile(const WCHAR *pszFileName, DWORD dwFlags) override
    {
        if (!pszFileName) return E_POINTER;
        std::u16string path;
        if (!safe_read_wstr(pszFileName, 4096, &path)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        filename_ = path;
        pthread_mutex_unlock(&lock_);
        std::shared_ptr<IGraphBuilder_> g;
        std::shared_ptr<MediaStreamFilterImpl> flt;
        HRESULT ehr = ensure_graph_and_filter(&g, &flt);
        if (ehr < 0) return ehr;
        pthread_mutex_lock(&lock_);
        if (!initialized_) {
            type_ = STREAMTYPE_READ_;
            flags_ = 0;
            initialized_ = true;
        }
        pthread_mutex_unlock(&lock_);
        if (!g) return E_FAIL;
        if (dwFlags & 4u /* AMMSF_NOCLOCK */) {
            IMediaFilter_ *mf = nullptr;
            if (g->QueryInterface(IID_IMediaFilter, (void **)&mf) >= 0 && mf) {
                mf->SetSyncSource(nullptr);
                mf->Release();
            }
        }
        HRESULT hr = S_OK;
        DWORD mode = dwFlags & 3u;
        if (mode == 2u /* AMMSF_NORENDER */) {
            IBaseFilter_ *src = nullptr;
            hr = g->AddSourceFilter((const WCHAR *)path.c_str(), (const WCHAR *)path.c_str(), &src);
            if (src) src->Release();
        } else if (mode == 0u /* AMMSF_RENDERTOEXISTING */) {
            if (!graph_has_unconnected_input(g.get())) {
                IBaseFilter_ *src = nullptr;
                hr = g->AddSourceFilter((const WCHAR *)path.c_str(), (const WCHAR *)path.c_str(), &src);
                if (src) src->Release();
                if (hr >= 0) hr = (HRESULT)0x80040217u; /* VFW_E_CANNOT_CONNECT */
            } else {
                hr = g->RenderFile((const WCHAR *)path.c_str(), nullptr);
            }
        } else {
            hr = g->RenderFile((const WCHAR *)path.c_str(), nullptr);
        }
        if (hr >= 0 && flt) flt->SupportSeeking(TRUE);
        if (hr >= 0 && (dwFlags & 8u /* AMMSF_RUN */)) SetState(STREAMSTATE_RUN_);
        return hr;
    }
    HRESULT WINAPI OpenMoniker(ttcom::IBindCtx *pCtx, ttcom::IMoniker *pMoniker, DWORD dwFlags) override
    {
        if (!pMoniker || !tt_probe_com_iface(pMoniker, 3, true)) return E_POINTER;
        if (pCtx && !tt_probe_com_iface(pCtx, 3, true)) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> g;
        std::shared_ptr<MediaStreamFilterImpl> flt;
        HRESULT ehr = ensure_graph_and_filter(&g, &flt);
        if (ehr < 0) return ehr;
        pthread_mutex_lock(&lock_);
        if (!initialized_) {
            type_ = STREAMTYPE_READ_;
            flags_ = 0;
            initialized_ = true;
        }
        pthread_mutex_unlock(&lock_);
        if (!g) return E_FAIL;
        if (dwFlags & 4u /* AMMSF_NOCLOCK */) {
            IMediaFilter_ *mf = nullptr;
            if (g->QueryInterface(IID_IMediaFilter, (void **)&mf) >= 0 && mf) {
                mf->SetSyncSource(nullptr);
                mf->Release();
            }
        }
        IFilterGraph2_ *fg2 = nullptr;
        HRESULT hr = g->QueryInterface(IID_IFilterGraph2, (void **)&fg2);
        if (hr < 0 || !fg2) return hr < 0 ? hr : E_NOINTERFACE;
        IBaseFilter_ *src = nullptr;
        hr = fg2->AddSourceFilterForMoniker(pMoniker, pCtx, nullptr, &src);
        fg2->Release();
        if (hr < 0 || !src) return hr < 0 ? hr : E_FAIL;
        DWORD mode = dwFlags & 3u;
        if (mode != 2u /* AMMSF_NORENDER */) {
            IEnumPins_ *ep = nullptr;
            if (src->EnumPins(&ep) >= 0 && ep) {
                IPin_ *p = nullptr;
                bool any_out = false, any_ok = false;
                while (ep->Next(1, &p, nullptr) == S_OK && p) {
                    PIN_DIRECTION dir = PINDIR_INPUT;
                    if (p->QueryDirection(&dir) >= 0 && dir == PINDIR_OUTPUT) {
                        any_out = true;
                        if (g->Render(p) >= 0) any_ok = true;
                    }
                    p->Release();
                }
                ep->Release();
                if (any_out && !any_ok) hr = (HRESULT)0x80040218u /* VFW_E_CANNOT_RENDER */;
            }
        }
        src->Release();
        if (hr >= 0 && flt) flt->SupportSeeking(TRUE);
        if (hr >= 0 && (dwFlags & 8u /* AMMSF_RUN */)) SetState(STREAMSTATE_RUN_);
        return hr;
    }
    HRESULT WINAPI Render(DWORD dwFlags) override
    {
        STREAM_TYPE_ st;
        std::shared_ptr<IGraphBuilder_> g;
        std::shared_ptr<MediaStreamFilterImpl> flt;
        pthread_mutex_lock(&lock_);
        st = type_;
        g = graph_;
        flt = filter_;
        pthread_mutex_unlock(&lock_);
        std::vector<std::shared_ptr<IAMMediaStream_>> snap;
        if (flt) {
            pthread_mutex_lock(&flt->lock_);
            snap = flt->streams_;
            pthread_mutex_unlock(&flt->lock_);
        }
        if (st == STREAMTYPE_WRITE_) {
            if (dwFlags & 1u /* AMMSF_RENDERALLSTREAMS */) return E_INVALIDARG;
            if (snap.empty()) return S_OK;
            if (!g) {
                HRESULT ehr = ensure_graph_and_filter(&g, &flt);
                if (ehr < 0) return ehr;
            }
            if (dwFlags & 4u /* AMMSF_NOCLOCK */) {
                IMediaFilter_ *mf = nullptr;
                if (g->QueryInterface(IID_IMediaFilter, (void **)&mf) >= 0 && mf) {
                    mf->SetSyncSource(nullptr);
                    mf->Release();
                }
            }
            bool rendered = false;
            for (auto &s : snap) {
                IPin_ *pin = nullptr;
                if (s && s->QueryInterface(IID_IPin, (void **)&pin) >= 0 && pin) {
                    HRESULT rhr = g->Render(pin);
                    pin->Release();
                    if (rhr >= 0) rendered = true;
                }
            }
            return rendered ? S_OK : (HRESULT)0x80040217u /* VFW_E_CANNOT_CONNECT */;
        }
        if (st == STREAMTYPE_TRANSFORM_) {
            return snap.empty() ? S_OK : (HRESULT)0x80040208u /* VFW_E_INVALID_DIRECTION */;
        }
        for (auto &s : snap) {
            IPin_ *pin = nullptr;
            if (s->QueryInterface(IID_IPin, (void **)&pin) >= 0 && pin) {
                IPin_ *peer = nullptr;
                HRESULT chr = pin->ConnectedTo(&peer);
                if (peer) peer->Release();
                pin->Release();
                if (chr >= 0) return S_OK;
            }
        }
        return (HRESULT)0x80040217u /* VFW_E_CANNOT_CONNECT */;
    }
};

HRESULT WINAPI AMMultiMediaStreamDSS::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AMMultiMediaStreamDSS::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AMMultiMediaStreamDSS::Release() { return owner_->Release(); }
HRESULT WINAPI AMMultiMediaStreamDSS::get_FileName(BSTR *pVal)
{
    if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    std::u16string f = owner_->filename_;
    pthread_mutex_unlock(&owner_->lock_);
    *pVal = alloc_bstr_u16(f);
    return *pVal ? S_OK : E_OUTOFMEMORY;
}
HRESULT WINAPI AMMultiMediaStreamDSS::put_FileName(BSTR newVal)
{
    if (!newVal) return E_POINTER;
    return owner_->OpenFile(newVal, 0);
}
HRESULT WINAPI AMMultiMediaStreamDSS::get_Video(DWORD *pVal)
{
    return locked_poke_field(owner_->lock_, owner_->video_state_, pVal);
}
HRESULT WINAPI AMMultiMediaStreamDSS::put_Video(DWORD newVal)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->video_state_ = newVal;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMMultiMediaStreamDSS::get_Audio(DWORD *pVal)
{
    return locked_poke_field(owner_->lock_, owner_->audio_state_, pVal);
}
HRESULT WINAPI AMMultiMediaStreamDSS::put_Audio(DWORD newVal)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->audio_state_ = newVal;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}

/* ================================================================== qcap: FileWriter, AviDest, CaptureGraphBuilder(2) */

class FileWriterFilter;
class FileWriterSink final : public IFileSinkFilter2_ {
public:
    FileWriterFilter *owner_;
    explicit FileWriterSink(FileWriterFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetFileName(const WCHAR *pszFileName, const AM_MEDIA_TYPE *pmt) override;
    HRESULT WINAPI GetCurFile(WCHAR **ppszFileName, AM_MEDIA_TYPE *pmt) override;
    HRESULT WINAPI SetMode(DWORD dwFlags) override;
    HRESULT WINAPI GetMode(DWORD *pdwFlags) override;
};

struct IPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};
struct IPersistMediaPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_ *pPropBag, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_ *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};
struct ISpecifyPropertyPages_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPages(void *pPages) = 0;
};
TT_GUID(IID_IPersistMediaPropertyBag_, 0x5738e040, 0xb67f, 0x11d0, 0xbd, 0x4d, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(IID_ISpecifyPropertyPages_,    0xb196b28b, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);

class FileWriterPersistStream final : public IPersistStream_ {
public:
    FileWriterFilter *owner_;
    bool dirty_ = false;
    explicit FileWriterPersistStream(FileWriterFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *clsid) override;
    HRESULT WINAPI IsDirty() override;
    HRESULT WINAPI Load(void *pStm) override;
    HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) override;
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override;
};

class FileWriterFilter final : public SafeBaseFilter {
public:
    GenericInPin *in_;
    FileWriterSink sink_{ this };
    FileWriterPersistStream pstream_{ this };
    FilterMiscFlagsTearOff misc_{ this, 1 /* AM_FILTER_MISC_FLAGS_IS_RENDERER */ };
    std::u16string file_;
    std::shared_ptr<AM_MEDIA_TYPE> mt_;
    DWORD mode_ = 0;
    HANDLE hfile_ = INVALID_HANDLE_VALUE;
    bool eos_ = false;
    bool complete_sent_ = false;

    FileWriterFilter() : SafeBaseFilter(CLSID_FileWriter), in_(new (std::nothrow) GenericInPin(this, DSW("in"), GUID_NULL_, nullptr, 512, 0))
    {
        if (in_) {
            in_->no_allocator_ = true;
            pins_.push_back(in_);
        }
    }
    ~FileWriterFilter()
    {
        if (hfile_ != INVALID_HANDLE_VALUE) {
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            if (auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle")) ch(hfile_);
            hfile_ = INVALID_HANDLE_VALUE;
        }
        mt_.reset();
    }

    HRESULT on_pause() override
    {
        if (state_ == State_Stopped && !file_.empty() && hfile_ == INVALID_HANDLE_VALUE) {
            typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            if (auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW")) {
                DWORD disp = (mode_ & 1u) ? 2u /* CREATE_ALWAYS */ : 4u /* OPEN_ALWAYS */;
                HANDLE h = cf((const WCHAR *)file_.c_str(), 0x40000000u /* GENERIC_WRITE */,
                              3u /* FILE_SHARE_READ | FILE_SHARE_WRITE */, nullptr, disp, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                if (h != INVALID_HANDLE_VALUE) hfile_ = h;
            }
        }
        complete_sent_ = false;
        return S_OK;
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        HRESULT hr = SafeBaseFilter::Run(start);
        if (hr < 0) return hr;
        bool send_now = false;
        {
            tt::ScopedLock l(lock_);
            if (state_ == State_Running && eos_ && !complete_sent_) {
                complete_sent_ = true;
                send_now = true;
            }
        }
        if (send_now) notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
        return hr;
    }
    HRESULT on_stop() override
    {
        HANDLE h = hfile_;
        hfile_ = INVALID_HANDLE_VALUE;
        eos_ = false;
        complete_sent_ = false;
        if (h != INVALID_HANDLE_VALUE) {
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            if (auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle")) ch(h);
        }
        if (in_ && in_->connected() && !in_->alloc_) return (HRESULT)0x8004020Au /* VFW_E_NO_ALLOCATOR */;
        return S_OK;
    }
    HRESULT receive(ds::InputPin *, IMediaSample_ *s) override
    {
        if (!s || !tt_probe_com_slots(s, { 3, 4, 5, 11 })) return E_POINTER;
        BYTE *ptr = nullptr;
        HRESULT phr;
        { tt::AppCall app; phr = s->GetPointer(&ptr); }
        if (phr < 0 || !ptr) return E_POINTER;
        LONGLONG start = 0, stop = 0;
        DWORD to_write = 0;
        bool has_pos = false;
        HRESULT thr;
        { tt::AppCall app; thr = s->GetTime(&start, &stop); }
        if (thr >= 0 && start >= 0 && stop > start) {
            LONGLONG span = stop - start;
            LONG cap;
            { tt::AppCall app; cap = s->GetSize(); }
            if (cap > 0 && span > cap) span = cap;
            if (span > 0 && span <= 0x10000000LL) {
                to_write = (DWORD)span;
                has_pos = true;
            }
        } else {
            LONG actual;
            { tt::AppCall app; actual = s->GetActualDataLength(); }
            if (actual > 0) to_write = (DWORD)actual;
        }
        if (to_write > 0 && !tt_mem_readable(ptr, to_write)) return E_POINTER;
        tt::ScopedLock l(lock_);
        if (hfile_ == INVALID_HANDLE_VALUE) return S_OK;
        if (to_write > 0) {
            if (has_pos) {
                typedef BOOL (WINAPI *sfp_t)(HANDLE, LONGLONG, LONGLONG *, DWORD);
                if (auto sfp = (sfp_t)tt_builtin_lookup("kernel32", "SetFilePointerEx")) sfp(hfile_, start, nullptr, 0 /* FILE_BEGIN */);
            }
            typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
            DWORD wr = 0;
            if (auto wf = (wf_t)tt_builtin_lookup("kernel32", "WriteFile")) wf(hfile_, ptr, to_write, &wr, nullptr);
        }
        return S_OK;
    }
    HRESULT end_of_stream(ds::InputPin *) override
    {
        bool send_now = false;
        {
            tt::ScopedLock l(lock_);
            eos_ = true;
            if (state_ == State_Running && !complete_sent_) {
                complete_sent_ = true;
                send_now = true;
            }
        }
        if (send_now) notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
        return S_OK;
    }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IFileSinkFilter_ || iid == IID_IFileSinkFilter2_) {
            AddRef();
            *out = static_cast<IFileSinkFilter2_ *>(&sink_);
            return S_OK;
        }
        if (iid == IID_IPersistStream_) {
            AddRef();
            *out = static_cast<IPersistStream_ *>(&pstream_);
            return S_OK;
        }
        if (iid == IID_IAMFilterMiscFlags) {
            AddRef();
            *out = static_cast<IAMFilterMiscFlags_ *>(&misc_);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI FileWriterPersistStream::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI FileWriterPersistStream::AddRef() { return owner_->AddRef(); }
ULONG WINAPI FileWriterPersistStream::Release() { return owner_->Release(); }
HRESULT WINAPI FileWriterPersistStream::GetClassID(GUID *clsid) { return owner_->GetClassID(clsid); }
HRESULT WINAPI FileWriterPersistStream::IsDirty()
{
    tt::ScopedLock l(owner_->lock_);
    return dirty_ ? S_OK : S_FALSE;
}
HRESULT WINAPI FileWriterPersistStream::Load(void *pStm)
{
    ISeqStream_ds *stm = nullptr;
    HRESULT hr = seq_stream_of(pStm, &stm);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<ISeqStream_ds *>(p)); });
    DWORD hdr[3] = {};
    ULONG got = 0;
    { tt::AppCall ac; hr = stm->Read(hdr, sizeof(hdr), &got); }
    if (hr < 0 || got != sizeof(hdr) || hdr[0] != 1u || hdr[2] > 4096u)
        return hr < 0 ? hr : E_FAIL;
    std::u16string path;
    if (hdr[2] > 0) {
        path.resize(hdr[2]);
        ULONG bytes = hdr[2] * (ULONG)sizeof(char16_t);
        got = 0;
        { tt::AppCall ac; hr = stm->Read(path.data(), bytes, &got); }
        if (hr < 0 || got != bytes) return hr < 0 ? hr : E_FAIL;
    }
    refs.undo(stm);
    {
        tt::ScopedLock l(owner_->lock_);
        owner_->mode_ = hdr[1] & 1u;
        owner_->file_ = std::move(path);
        dirty_ = false;
    }
    return S_OK;
}
HRESULT WINAPI FileWriterPersistStream::Save(void *pStm, BOOL fClearDirty)
{
    ISeqStream_ds *stm = nullptr;
    HRESULT hr = seq_stream_of(pStm, &stm);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<ISeqStream_ds *>(p)); });
    DWORD mode = 0;
    std::u16string path;
    {
        tt::ScopedLock l(owner_->lock_);
        mode = owner_->mode_;
        path = owner_->file_;
    }
    DWORD hdr[3] = { 1u, mode, (DWORD)path.size() };
    ULONG wr = 0;
    { tt::AppCall ac; hr = stm->Write(hdr, sizeof(hdr), &wr); }
    if (hr >= 0 && wr != sizeof(hdr)) hr = E_FAIL;
    if (hr >= 0 && !path.empty()) {
        ULONG bytes = (ULONG)(path.size() * sizeof(char16_t));
        wr = 0;
        { tt::AppCall ac; hr = stm->Write(path.data(), bytes, &wr); }
        if (hr >= 0 && wr != bytes) hr = E_FAIL;
    }
    refs.undo(stm);
    if (hr >= 0 && fClearDirty) {
        tt::ScopedLock l(owner_->lock_);
        dirty_ = false;
    }
    return hr;
}
HRESULT WINAPI FileWriterPersistStream::GetSizeMax(uint64_t *pcbSize)
{
    if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(*pcbSize))) return E_POINTER;
    uint64_t sz;
    { tt::ScopedLock l(owner_->lock_); sz = 3 * sizeof(DWORD) + (uint64_t)owner_->file_.size() * sizeof(char16_t); }
    return tt_poke_copy(pcbSize, &sz, sizeof(sz)) ? S_OK : E_POINTER;
}

HRESULT WINAPI FileWriterSink::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI FileWriterSink::AddRef() { return owner_->AddRef(); }
ULONG WINAPI FileWriterSink::Release() { return owner_->Release(); }
HRESULT WINAPI FileWriterSink::SetFileName(const WCHAR *pszFileName, const AM_MEDIA_TYPE *pmt)
{
    if (!pszFileName) return E_POINTER;
    std::u16string s;
    if (!safe_read_wstr(pszFileName, 4096, &s)) return E_POINTER;
    HRESULT hr = S_OK;
    std::shared_ptr<AM_MEDIA_TYPE> next_mt;
    if (pmt) {
        next_mt = make_mt_shared(pmt, &hr);
        if (hr < 0) return hr;
    }
    std::shared_ptr<AM_MEDIA_TYPE> old_mt;
    {
        tt::ScopedLock l(owner_->lock_);
        owner_->file_ = std::move(s);
        owner_->pstream_.dirty_ = true;
        old_mt.swap(owner_->mt_);
        owner_->mt_.swap(next_mt);
        if (owner_->in_) {
            owner_->in_->accept_major_ =
                (owner_->mt_ && owner_->mt_->majortype != GUID_NULL_) ? owner_->mt_->majortype : MEDIATYPE_Stream;
        }
    }
    return S_OK;
}
HRESULT WINAPI FileWriterSink::GetCurFile(WCHAR **ppszFileName, AM_MEDIA_TYPE *pmt)
{
    if (!ppszFileName || !tt_mem_writable(ppszFileName, sizeof(*ppszFileName))) return E_POINTER;
    *ppszFileName = nullptr;
    if (pmt && !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
    std::u16string f;
    std::shared_ptr<AM_MEDIA_TYPE> cur_mt;
    {
        tt::ScopedLock l(owner_->lock_);
        f = owner_->file_;
        cur_mt = owner_->mt_;
    }
    if (!f.empty()) {
        *ppszFileName = co_dup_u16(f);
        if (!*ppszFileName) return E_OUTOFMEMORY;
    }
    if (pmt) {
        memset(pmt, 0, sizeof(*pmt));
        if (cur_mt && cur_mt->majortype != GUID_NULL_) {
            HRESULT hr = safe_mt_copy(pmt, cur_mt.get());
            if (hr < 0) {
                if (*ppszFileName) { tt_CoTaskMemFree(*ppszFileName); *ppszFileName = nullptr; }
                return hr;
            }
        }
    }
    return S_OK;
}
HRESULT WINAPI FileWriterSink::SetMode(DWORD dwFlags)
{
    if (dwFlags & ~1u /* AM_FILE_OVERWRITE */) return E_INVALIDARG;
    tt::ScopedLock l(owner_->lock_);
    owner_->mode_ = dwFlags;
    owner_->pstream_.dirty_ = true;
    return S_OK;
}
HRESULT WINAPI FileWriterSink::GetMode(DWORD *pdwFlags)
{
    return locked_poke_field(owner_->lock_, owner_->mode_, pdwFlags);
}

class AviDestFilter;
class AviMuxPersistBagTearOff final : public IPersistMediaPropertyBag_ {
public:
    AviDestFilter *owner_;
    explicit AviMuxPersistBagTearOff(AviDestFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *clsid) override;
    HRESULT WINAPI InitNew() override { return S_OK; }
    HRESULT WINAPI Load(IPropertyBag_ *, void *) override { return S_OK; }
    HRESULT WINAPI Save(IPropertyBag_ *, BOOL, BOOL) override { return S_OK; }
};
class AviMuxPagesTearOff final : public ISpecifyPropertyPages_ {
public:
    AviDestFilter *owner_;
    explicit AviMuxPagesTearOff(AviDestFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPages(void *pPages) override
    {
        struct CAUUID_ { ULONG cElems; GUID *pElems; };
        if (!pPages || !tt_mem_writable(pPages, sizeof(CAUUID_))) return E_POINTER;
        memset(pPages, 0, sizeof(CAUUID_));
        return S_OK;
    }
};
class AviMuxInPin final : public ds::InputPin {
public:
    struct StreamCtrlTearOff final : public IAMStreamControl_ {
        AviMuxInPin *pin_;
        StreamCtrlState sc_;
        explicit StreamCtrlTearOff(AviMuxInPin *p) : pin_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return pin_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return pin_->AddRef(); }
        ULONG WINAPI Release() override { return pin_->Release(); }
        HRESULT WINAPI StartAt(const REFERENCE_TIME *st, DWORD cookie) override { return sc_.start_at(pin_->filter_->lock_, st, cookie); }
        HRESULT WINAPI StopAt(const REFERENCE_TIME *sp, BOOL extra, DWORD cookie) override { return sc_.stop_at(pin_->filter_->lock_, sp, extra, cookie); }
        HRESULT WINAPI GetInfo(void *info) override { return sc_.get_info(pin_->filter_->lock_, info); }
    };
    struct PropBagTearOff final : public IPropertyBag_ {
        struct OwnedVar {
            LONG refs_ = 1;
            VARIANT v;
            OwnedVar() { tt_VariantInit(&v); }
            ~OwnedVar() { tt_VariantClear(&v); }
        };
        AviMuxInPin *pin_;
        std::map<std::u16string, DsRefPtr<OwnedVar>> props_;
        explicit PropBagTearOff(AviMuxInPin *p) : pin_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return pin_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return pin_->AddRef(); }
        ULONG WINAPI Release() override { return pin_->Release(); }
        HRESULT WINAPI Read(const WCHAR *name, VARIANT *var, tt::IUnknown *) override
        {
            if (!name || !var || !tt_mem_writable(var, sizeof(*var))) return E_POINTER;
            std::u16string key;
            if (!safe_read_wstr(name, 256, &key)) return E_POINTER;
            DsRefPtr<OwnedVar> cur;
            {
                tt::ScopedLock l(pin_->filter_->lock_);
                auto it = props_.find(key);
                if (it == props_.end()) return E_INVALIDARG;
                cur = it->second;
            }
            return tt_VariantCopy(var, &cur->v);
        }
        HRESULT WINAPI Write(const WCHAR *name, VARIANT *var) override
        {
            if (!name || !var || !tt_mem_readable(var, sizeof(*var))) return E_POINTER;
            std::u16string key;
            if (!safe_read_wstr(name, 256, &key)) return E_POINTER;
            DsRefPtr<OwnedVar> nv(new (std::nothrow) OwnedVar());
            if (!nv) return E_OUTOFMEMORY;
            HRESULT hr = tt_VariantCopy(&nv->v, var);
            if (hr < 0) return hr;
            DsRefPtr<OwnedVar> old;
            {
                tt::ScopedLock l(pin_->filter_->lock_);
                auto it = props_.find(key);
                if (it != props_.end()) {
                    old = std::move(it->second);
                    it->second = std::move(nv);
                } else {
                    props_.emplace(std::move(key), std::move(nv));
                }
            }
            return S_OK;
        }
    };
    StreamCtrlTearOff ctrl_{ this };
    PropBagTearOff bag_{ this };
    AviMuxInPin(ds::BaseFilter *f, const WCHAR *name) : ds::InputPin(f, name) {}
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        if (mt->majortype == MEDIATYPE_Audio)
            return (mt->formattype == FORMAT_WaveFormatEx && mt->pbFormat && mt->cbFormat >= 16) ? S_OK : S_FALSE;
        if (mt->majortype == MEDIATYPE_Video)
            return (mt->formattype == FORMAT_VideoInfo && mt->pbFormat && mt->cbFormat >= sizeof(VIDEOINFOHEADER_)) ? S_OK : S_FALSE;
        return S_FALSE;
    }
    HRESULT allocator_requirements(ALLOCATOR_PROPERTIES *props) override
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        props->cbAlign = 1;
        props->cbPrefix = 8;
        return S_OK;
    }
    HRESULT notify_allocator(IMemAllocator_ *alloc, BOOL) override
    {
        if (!alloc || !tt_probe_com_slots(alloc, { 4 })) return E_POINTER;
        ALLOCATOR_PROPERTIES ap{};
        { tt::AppCall app; alloc->GetProperties(&ap); }
        return S_OK;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IAMStreamControl_) { AddRef(); *out = static_cast<IAMStreamControl_ *>(&ctrl_); return S_OK; }
        if (iid == IID_IPropertyBag_) { AddRef(); *out = static_cast<IPropertyBag_ *>(&bag_); return S_OK; }
        return ds::InputPin::query_extra(iid, out);
    }
};
class AviMuxConfigTearOff final : public IConfigAviMux_ {
public:
    AviDestFilter *owner_;
    explicit AviMuxConfigTearOff(AviDestFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetMasterStream(LONG iStream) override;
    HRESULT WINAPI GetMasterStream(LONG *pStream) override;
    HRESULT WINAPI SetOutputCompatibilityIndex(BOOL fOldIndex) override;
    HRESULT WINAPI GetOutputCompatibilityIndex(BOOL *pfOldIndex) override;
};

class AviMuxInterleavingTearOff final : public IConfigInterleaving_ {
public:
    AviDestFilter *owner_;
    explicit AviMuxInterleavingTearOff(AviDestFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI put_Mode(int mode) override;
    HRESULT WINAPI get_Mode(int *pMode) override;
    HRESULT WINAPI put_Interleaving(const REFERENCE_TIME *prtInterleave, const REFERENCE_TIME *prtPreroll) override;
    HRESULT WINAPI get_Interleaving(REFERENCE_TIME *prtInterleave, REFERENCE_TIME *prtPreroll) override;
};

class AviMuxSeekingTearOff final : public IMediaSeeking_ {
public:
    AviDestFilter *owner_;
    explicit AviMuxSeekingTearOff(AviDestFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCapabilities(DWORD *caps) override;
    HRESULT WINAPI CheckCapabilities(DWORD *caps) override;
    HRESULT WINAPI IsFormatSupported(const GUID *fmt) override;
    HRESULT WINAPI QueryPreferredFormat(GUID *fmt) override;
    HRESULT WINAPI GetTimeFormat(GUID *fmt) override;
    HRESULT WINAPI IsUsingTimeFormat(const GUID *fmt) override;
    HRESULT WINAPI SetTimeFormat(const GUID *fmt) override;
    HRESULT WINAPI GetDuration(LONGLONG *d) override;
    HRESULT WINAPI GetStopPosition(LONGLONG *stop) override;
    HRESULT WINAPI GetCurrentPosition(LONGLONG *cur) override;
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *target, const GUID *tf, LONGLONG src, const GUID *sf) override;
    HRESULT WINAPI SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf) override;
    HRESULT WINAPI GetPositions(LONGLONG *cur, LONGLONG *stop) override;
    HRESULT WINAPI GetAvailable(LONGLONG *earliest, LONGLONG *latest) override;
    HRESULT WINAPI SetRate(double rate) override;
    HRESULT WINAPI GetRate(double *rate) override;
    HRESULT WINAPI GetPreroll(LONGLONG *preroll) override;
};

class AviDestFilter final : public SafeBaseFilter {
public:
    AviMuxInPin *in_;
    GenericOutPin *out_;
    AviMuxConfigTearOff cfg_{ this };
    AviMuxInterleavingTearOff ilv_{ this };
    AviMuxSeekingTearOff seek_{ this };
    AviMuxPersistBagTearOff pbag_{ this };
    struct AviDestPersistStream final : IPersistStream_ {
        AviDestFilter *owner_;
        explicit AviDestPersistStream(AviDestFilter *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *clsid) override { return owner_->GetClassID(clsid); }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI Save(void *pStm, BOOL) override { return pStm ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override
        {
            if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(*pcbSize))) return E_POINTER;
            *pcbSize = 0;
            return S_OK;
        }
    };
    AviDestPersistStream pstream_{ this };
    AviMuxPagesTearOff pages_{ this };
    LONG master_stream_ = -1;
    BOOL old_index_ = TRUE;
    int interleave_mode_ = 0;
    REFERENCE_TIME interleave_time_ = 10000000;
    REFERENCE_TIME preroll_time_ = 0;
    GUID time_format_ = TIME_FORMAT_MEDIA_TIME;

    AviDestFilter()
        : SafeBaseFilter(CLSID_AviDest),
          in_(new (std::nothrow) AviMuxInPin(this, DSW("Input 01"))),
          out_(in_ ? new (std::nothrow) GenericOutPin(this, DSW("AVI Out"), in_, MEDIATYPE_Stream, MEDIASUBTYPE_Avi, nullptr, 7) : nullptr)
    {
        /* Windows AVI Mux enumerates its output pin ("AVI Out") before input pins ("Input 01"). */
        if (out_) pins_.push_back(out_);
        if (in_) pins_.push_back(in_);
    }
    bool pins_ok() const { return in_ && out_; }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        HRESULT hr = SafeBaseFilter::Run(start);
        if (hr >= 0 && in_) {
            IPin_ *up = nullptr;
            if (in_->ConnectedTo(&up) >= 0 && up) {
                IMediaSeeking_ *sk = nullptr;
                if (up->QueryInterface(IID_IMediaSeeking, (void **)&sk) >= 0 && sk) {
                    LONGLONG cur = 0, stop = 0;
                    sk->GetPositions(&cur, &stop);
                    sk->Release();
                }
                up->Release();
            }
        }
        return hr;
    }
    HRESULT WINAPI Stop() override
    {
        std::shared_ptr<IMemInputPin_> inp;
        {
            tt::ScopedLock l(lock_);
            if (out_ && out_->connected()) inp = out_->rec_input_ref_;
        }
        if (inp) {
            static const GUID kIID_IStream = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            tt::IUnknown *stm = nullptr;
            if (inp->QueryInterface(kIID_IStream, (void **)&stm) >= 0 && stm) stm->Release();
        }
        return SafeBaseFilter::Stop();
    }
    HRESULT receive(ds::InputPin *, IMediaSample_ *s) override
    {
        if (!s || !tt_probe_com_slots(s, { 3, 4, 5, 7, 9, 11, 13, 15, 17 })) return E_POINTER;
        tt::IUnknown *s2 = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = s->QueryInterface(IID_IMediaSample2, (void **)&s2); }
        if (qhr >= 0 && s2) tt::com_release_safe(s2);
        REFERENCE_TIME st = 0, en = 0;
        AM_MEDIA_TYPE *mt = nullptr;
        BYTE *ptr = nullptr;
        LONGLONG ms = 0, me = 0;
        HRESULT mhr;
        {
            tt::AppCall app;
            (void)s->IsDiscontinuity();
            (void)s->IsPreroll();
            (void)s->IsSyncPoint();
            (void)s->GetTime(&st, &en);
            mhr = s->GetMediaType(&mt);
            (void)s->GetPointer(&ptr);
            (void)s->GetActualDataLength();
            (void)s->GetSize();
            (void)s->GetMediaTime(&ms, &me);
        }
        if (mhr == S_OK && mt) ds::mt_delete(mt);
        return S_OK;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IConfigAviMux_) {
            AddRef();
            *out = static_cast<IConfigAviMux_ *>(&cfg_);
            return S_OK;
        }
        if (iid == IID_IConfigInterleaving_) {
            AddRef();
            *out = static_cast<IConfigInterleaving_ *>(&ilv_);
            return S_OK;
        }
        if (iid == IID_IMediaSeeking) {
            AddRef();
            *out = static_cast<IMediaSeeking_ *>(&seek_);
            return S_OK;
        }
        if (iid == IID_IPersistMediaPropertyBag_) {
            AddRef();
            *out = static_cast<IPersistMediaPropertyBag_ *>(&pbag_);
            return S_OK;
        }
        if (iid == IID_IPersistStream_) {
            AddRef();
            *out = static_cast<IPersistStream_ *>(&pstream_);
            return S_OK;
        }
        if (iid == IID_ISpecifyPropertyPages_) {
            AddRef();
            *out = static_cast<ISpecifyPropertyPages_ *>(&pages_);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI AviMuxPersistBagTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AviMuxPersistBagTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AviMuxPersistBagTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AviMuxPersistBagTearOff::GetClassID(GUID *clsid) { return owner_->GetClassID(clsid); }
HRESULT WINAPI AviMuxPagesTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AviMuxPagesTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AviMuxPagesTearOff::Release() { return owner_->Release(); }

HRESULT WINAPI AviMuxConfigTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AviMuxConfigTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AviMuxConfigTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AviMuxConfigTearOff::SetMasterStream(LONG iStream)
{
    tt::ScopedLock l(owner_->lock_);
    owner_->master_stream_ = iStream;
    return S_OK;
}
HRESULT WINAPI AviMuxConfigTearOff::GetMasterStream(LONG *pStream)
{
    return locked_poke_field(owner_->lock_, owner_->master_stream_, pStream);
}
HRESULT WINAPI AviMuxConfigTearOff::SetOutputCompatibilityIndex(BOOL fOldIndex)
{
    tt::ScopedLock l(owner_->lock_);
    owner_->old_index_ = fOldIndex ? TRUE : FALSE;
    return S_OK;
}
HRESULT WINAPI AviMuxConfigTearOff::GetOutputCompatibilityIndex(BOOL *pfOldIndex)
{
    return locked_poke_field(owner_->lock_, owner_->old_index_, pfOldIndex);
}

HRESULT WINAPI AviMuxInterleavingTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AviMuxInterleavingTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AviMuxInterleavingTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AviMuxInterleavingTearOff::put_Mode(int mode)
{
    if (mode < 0 || mode > 3) return E_INVALIDARG;
    bool need_reconn = false;
    {
        tt::ScopedLock l(owner_->lock_);
        if (owner_->interleave_mode_ != mode) {
            owner_->interleave_mode_ = mode;
            if (owner_->out_->connected()) need_reconn = true;
        }
    }
    if (need_reconn) {
        FILTER_INFO fi{};
        if (owner_->QueryFilterInfo(&fi) >= 0 && fi.pGraph) {
            fi.pGraph->Reconnect(owner_->out_);
            fi.pGraph->Release();
        }
    }
    return S_OK;
}
HRESULT WINAPI AviMuxInterleavingTearOff::get_Mode(int *pMode)
{
    return locked_poke_field(owner_->lock_, owner_->interleave_mode_, pMode);
}
HRESULT WINAPI AviMuxInterleavingTearOff::put_Interleaving(const REFERENCE_TIME *prtInterleave, const REFERENCE_TIME *prtPreroll)
{
    REFERENCE_TIME iv = 0, pr = 0;
    if (prtInterleave && (!tt_mem_readable(prtInterleave, sizeof(*prtInterleave)) || !tt_peek_copy(&iv, prtInterleave, sizeof(iv)))) return E_POINTER;
    if (prtPreroll && (!tt_mem_readable(prtPreroll, sizeof(*prtPreroll)) || !tt_peek_copy(&pr, prtPreroll, sizeof(pr)))) return E_POINTER;
    tt::ScopedLock l(owner_->lock_);
    if (prtInterleave) owner_->interleave_time_ = iv;
    if (prtPreroll) owner_->preroll_time_ = pr;
    return S_OK;
}
HRESULT WINAPI AviMuxInterleavingTearOff::get_Interleaving(REFERENCE_TIME *prtInterleave, REFERENCE_TIME *prtPreroll)
{
    if (prtInterleave && !tt_mem_writable(prtInterleave, sizeof(*prtInterleave))) return E_POINTER;
    if (prtPreroll && !tt_mem_writable(prtPreroll, sizeof(*prtPreroll))) return E_POINTER;
    REFERENCE_TIME iv, pr;
    {
        tt::ScopedLock l(owner_->lock_);
        iv = owner_->interleave_time_;
        pr = owner_->preroll_time_;
    }
    if ((prtInterleave && !tt_poke_copy(prtInterleave, &iv, sizeof(iv))) ||
        (prtPreroll && !tt_poke_copy(prtPreroll, &pr, sizeof(pr))))
        return E_POINTER;
    return S_OK;
}

HRESULT WINAPI AviMuxSeekingTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AviMuxSeekingTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AviMuxSeekingTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AviMuxSeekingTearOff::GetCapabilities(DWORD *caps)
{
    if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
    *caps = AM_SEEKING_CanGetCurrentPos | AM_SEEKING_CanGetDuration;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::CheckCapabilities(DWORD *caps)
{
    if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
    DWORD want = *caps;
    if (!want) return E_INVALIDARG;
    constexpr DWORD kSupp = AM_SEEKING_CanGetCurrentPos | AM_SEEKING_CanGetDuration;
    *caps = want & kSupp;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::IsFormatSupported(const GUID *fmt)
{
    if (!fmt || !tt_mem_readable(fmt, sizeof(GUID))) return E_POINTER;
    GUID g{};
    memcpy(&g, fmt, sizeof(GUID));
    return (g == TIME_FORMAT_MEDIA_TIME || g == TIME_FORMAT_BYTE) ? S_OK : S_FALSE;
}
HRESULT WINAPI AviMuxSeekingTearOff::QueryPreferredFormat(GUID *fmt)
{
    if (!fmt || !tt_mem_writable(fmt, sizeof(GUID))) return E_POINTER;
    *fmt = TIME_FORMAT_MEDIA_TIME;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::GetTimeFormat(GUID *fmt)
{
    return locked_poke_field(owner_->lock_, owner_->time_format_, fmt);
}
HRESULT WINAPI AviMuxSeekingTearOff::IsUsingTimeFormat(const GUID *fmt)
{
    if (!fmt || !tt_mem_readable(fmt, sizeof(GUID))) return E_POINTER;
    GUID g{};
    memcpy(&g, fmt, sizeof(GUID));
    tt::ScopedLock l(owner_->lock_);
    if (g == owner_->time_format_) return S_OK;
    if (owner_->time_format_ == TIME_FORMAT_MEDIA_TIME && g == TIME_FORMAT_BYTE) return S_OK;
    return S_FALSE;
}
HRESULT WINAPI AviMuxSeekingTearOff::SetTimeFormat(const GUID *fmt)
{
    if (!fmt || !tt_mem_readable(fmt, sizeof(GUID))) return E_POINTER;
    GUID g{};
    memcpy(&g, fmt, sizeof(GUID));
    if (!(g == TIME_FORMAT_MEDIA_TIME) && !(g == TIME_FORMAT_BYTE)) return E_INVALIDARG;
    tt::ScopedLock l(owner_->lock_);
    owner_->time_format_ = g;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::GetDuration(LONGLONG *d)
{
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
    *d = 0;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::GetStopPosition(LONGLONG *stop)
{
    if (!stop || !tt_mem_writable(stop, sizeof(*stop))) return E_POINTER;
    *stop = 0;
    return E_NOTIMPL;
}
HRESULT WINAPI AviMuxSeekingTearOff::GetCurrentPosition(LONGLONG *cur)
{
    if (!cur || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
    *cur = 0;
    return S_OK;
}
HRESULT WINAPI AviMuxSeekingTearOff::ConvertTimeFormat(LONGLONG *target, const GUID *, LONGLONG, const GUID *)
{
    if (!target || !tt_mem_writable(target, sizeof(*target))) return E_POINTER;
    return E_NOTIMPL;
}
HRESULT WINAPI AviMuxSeekingTearOff::SetPositions(LONGLONG *, DWORD, LONGLONG *, DWORD) { return E_NOTIMPL; }
HRESULT WINAPI AviMuxSeekingTearOff::GetPositions(LONGLONG *cur, LONGLONG *stop)
{
    if (cur && tt_mem_writable(cur, sizeof(*cur))) *cur = 0;
    if (stop && tt_mem_writable(stop, sizeof(*stop))) *stop = 0;
    return E_NOTIMPL;
}
HRESULT WINAPI AviMuxSeekingTearOff::GetAvailable(LONGLONG *e, LONGLONG *l)
{
    if (e && tt_mem_writable(e, sizeof(*e))) *e = 0;
    if (l && tt_mem_writable(l, sizeof(*l))) *l = 0;
    return E_NOTIMPL;
}
HRESULT WINAPI AviMuxSeekingTearOff::SetRate(double) { return E_NOTIMPL; }
HRESULT WINAPI AviMuxSeekingTearOff::GetRate(double *r) { if (r && tt_mem_writable(r, sizeof(*r))) *r = 1.0; return E_NOTIMPL; }
HRESULT WINAPI AviMuxSeekingTearOff::GetPreroll(LONGLONG *p) { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }

struct IAMCopyCapProg_ds : tt::IUnknown {
    virtual HRESULT WINAPI Progress(int iProgress) = 0;
};

class CaptureGraphBuilder2Impl;
class CaptureGraphBuilder1TearOff final : public ICaptureGraphBuilder_ {
public:
    CaptureGraphBuilder2Impl *owner_;
    explicit CaptureGraphBuilder1TearOff(CaptureGraphBuilder2Impl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetFiltergraph(IGraphBuilder_ *pfg) override;
    HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **ppfg) override;
    HRESULT WINAPI SetOutputFileName(const GUID *pType, const WCHAR *lpstrFile, IBaseFilter_ **ppf, IFileSinkFilter_ **ppSink) override;
    HRESULT WINAPI FindInterface(const GUID *pCategory, IBaseFilter_ *pf, const GUID &riid, void **ppint) override;
    HRESULT WINAPI RenderStream(const GUID *pCategory, tt::IUnknown *pSource, IBaseFilter_ *pfCompressor, IBaseFilter_ *pfRenderer) override;
    HRESULT WINAPI ControlStream(const GUID *pCategory, IBaseFilter_ *pFilter, REFERENCE_TIME *pstart, REFERENCE_TIME *pstop, WORD wStartCookie, WORD wStopCookie) override;
    HRESULT WINAPI AllocCapFile(const WCHAR *lpstr, ULONGLONG dwlSize) override;
    HRESULT WINAPI CopyCaptureFile(WCHAR *lpwstrOld, WCHAR *lpwstrNew, int fAllowEscAbort, tt::IUnknown *pCallback) override;
};

class CaptureGraphBuilder2Impl final : public tt::AggCom<CaptureGraphBuilder2Impl, ICaptureGraphBuilder2_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<IGraphBuilder_> graph_;
    CaptureGraphBuilder1TearOff cgb1_{ this };

    ~CaptureGraphBuilder2Impl()
    {
        graph_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT ensure_graph(std::shared_ptr<IGraphBuilder_> *out)
    {
        std::shared_ptr<IGraphBuilder_> cur;
        pthread_mutex_lock(&lock_);
        cur = graph_;
        pthread_mutex_unlock(&lock_);
        if (!cur) {
            IGraphBuilder_ *raw = nullptr;
            HRESULT hr = co_create_helper(CLSID_FilterGraph, IID_IGraphBuilder, (void **)&raw);
            if (hr < 0) return hr;
            std::shared_ptr<IGraphBuilder_> created = make_com_shared(raw, false);
            pthread_mutex_lock(&lock_);
            if (!graph_) graph_ = created;
            cur = graph_;
            pthread_mutex_unlock(&lock_);
        }
        *out = std::move(cur);
        return S_OK;
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_ICaptureGraphBuilder2_) {
            AddRef();
            *out = static_cast<ICaptureGraphBuilder2_ *>(this);
            return S_OK;
        }
        if (g == IID_ICaptureGraphBuilder_) {
            AddRef();
            *out = static_cast<ICaptureGraphBuilder_ *>(&cgb1_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI SetFiltergraph(IGraphBuilder_ *pfg) override
    {
        if (!tt_probe_com_iface(pfg, 3, true)) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> next = make_com_shared(pfg);
        pthread_mutex_lock(&lock_);
        if (graph_) {
            pthread_mutex_unlock(&lock_);
            return E_UNEXPECTED;
        }
        graph_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **ppfg) override
    {
        if (!ppfg || !tt_mem_writable(ppfg, sizeof(*ppfg))) return E_POINTER;
        *ppfg = nullptr;
        std::shared_ptr<IGraphBuilder_> g;
        pthread_mutex_lock(&lock_);
        g = graph_;
        pthread_mutex_unlock(&lock_);
        if (!g) return E_FAIL;
        *ppfg = g.get();
        g->AddRef();
        return S_OK;
    }

    HRESULT WINAPI SetOutputFileName(const GUID *pType, const WCHAR *lpstrFile, IBaseFilter_ **ppf, IFileSinkFilter_ **ppSink) override
    {
        if (ppf) { if (!tt_mem_writable(ppf, sizeof(*ppf))) return E_POINTER; *ppf = nullptr; }
        if (ppSink) { if (!tt_mem_writable(ppSink, sizeof(*ppSink))) return E_POINTER; *ppSink = nullptr; }
        if (!pType || !tt_mem_readable(pType, sizeof(GUID)) || !lpstrFile) return E_POINTER;
        std::u16string path;
        if (!safe_read_wstr(lpstrFile, 4096, &path)) return E_POINTER;

        std::shared_ptr<IGraphBuilder_> g;
        HRESULT hr = ensure_graph(&g);
        if (hr < 0) return hr;

        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IBaseFilter_ *mux = nullptr;
        hr = co_create_helper(CLSID_AviDest, IID_IBaseFilter, (void **)&mux);
        if (hr < 0 || !mux) return hr < 0 ? hr : E_FAIL;
        refs.hold(mux, rel_com);

        IBaseFilter_ *fw = nullptr;
        hr = co_create_helper(CLSID_FileWriter, IID_IBaseFilter, (void **)&fw);
        if (hr < 0 || !fw) return hr < 0 ? hr : E_FAIL;
        refs.hold(fw, rel_com);

        IFileSinkFilter_ *sink = nullptr;
        hr = fw->QueryInterface(IID_IFileSinkFilter_, (void **)&sink);
        if (hr >= 0 && sink) {
            refs.hold(sink, rel_com);
            hr = sink->SetFileName((const WCHAR *)path.c_str(), nullptr);
        }
        if (hr >= 0) {
            g->AddFilter(mux, DSW("Mux"));
            g->AddFilter(fw, DSW("File Writer"));
            IPin_ *pout = nullptr, *pin = nullptr;
            if (FindPin(mux, PINDIR_OUTPUT, nullptr, nullptr, TRUE, 0, &pout) >= 0 && pout) {
                refs.hold(pout, rel_com);
                if (FindPin(fw, PINDIR_INPUT, nullptr, nullptr, TRUE, 0, &pin) >= 0 && pin) {
                    refs.hold(pin, rel_com);
                    g->ConnectDirect(pout, pin, nullptr);
                    refs.undo(pin);
                }
                refs.undo(pout);
            }
            if (ppf) { mux->AddRef(); *ppf = mux; }
            if (ppSink && sink) { sink->AddRef(); *ppSink = sink; }
        }
        return hr;
    }

    static HRESULT find_iface_dir(IBaseFilter_ *flt, PIN_DIRECTION dir, const GUID &g, void **ppint, int depth = 0)
    {
        if (!flt || depth > 32 || !tt_probe_com_slots(flt, { 10 })) return E_FAIL;
        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IEnumPins_ *ep = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = flt->EnumPins(&ep); }
        if (ehr < 0 || !ep) return E_FAIL;
        refs.hold(ep, rel_com);
        if (!tt_probe_com_slots(ep, { 3 })) return E_FAIL;
        for (;;) {
            IPin_ *p = nullptr;
            HRESULT nhr;
            { tt::AppCall app; nhr = ep->Next(1, &p, nullptr); }
            if (nhr != S_OK || !p) break;
            refs.hold(p, rel_com);
            if (!tt_probe_com_slots(p, { 6, 9 })) { refs.undo(p); continue; }
            PIN_DIRECTION d = PINDIR_INPUT;
            HRESULT dhr;
            { tt::AppCall app; dhr = p->QueryDirection(&d); }
            if (dhr >= 0 && d == dir) {
                HRESULT qhr;
                { tt::AppCall app; qhr = p->QueryInterface(g, ppint); }
                if (qhr >= 0) return S_OK;
                IPin_ *peer = nullptr;
                HRESULT chr;
                { tt::AppCall app; chr = p->ConnectedTo(&peer); }
                if (chr >= 0 && peer) {
                    refs.hold(peer, rel_com);
                    if (tt_probe_com_slots(peer, { 8 })) {
                        HRESULT pqhr;
                        { tt::AppCall app; pqhr = peer->QueryInterface(g, ppint); }
                        if (pqhr >= 0) return S_OK;
                        PIN_INFO pi{};
                        HRESULT pihr;
                        { tt::AppCall app; pihr = peer->QueryPinInfo(&pi); }
                        if (pihr >= 0 && pi.pFilter) {
                            refs.hold(pi.pFilter, rel_com);
                            HRESULT hr = E_FAIL;
                            if (tt_probe_com_iface(pi.pFilter, 3, true)) {
                                { tt::AppCall app; hr = pi.pFilter->QueryInterface(g, ppint); }
                                if (hr < 0) hr = find_iface_dir(pi.pFilter, dir, g, ppint, depth + 1);
                            }
                            refs.undo(pi.pFilter);
                            if (hr >= 0) return S_OK;
                        }
                    }
                    refs.undo(peer);
                }
            }
            refs.undo(p);
        }
        return E_FAIL;
    }

    HRESULT WINAPI FindInterface(const GUID *pCategory, const GUID *pType, IBaseFilter_ *pf, const GUID &riid, void **ppint) override
    {
        static const GUID kLOOK_UPSTREAM_ONLY   = { 0xac798be0, 0x98e3, 0x11d1, { 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5 } };
        static const GUID kLOOK_DOWNSTREAM_ONLY = { 0xac798be1, 0x98e3, 0x11d1, { 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5 } };
        GUID g{};
        if (!probe_qi_args(riid, ppint, &g)) return E_POINTER;
        if (!tt_probe_com_iface(pf, 3, true)) return E_POINTER;
        if (pCategory && !tt_mem_readable(pCategory, sizeof(GUID))) return E_POINTER;
        if (pType && !tt_mem_readable(pType, sizeof(GUID))) return E_POINTER;
        GUID cat{};
        bool has_cat = false;
        if (pCategory) { memcpy(&cat, pCategory, sizeof(GUID)); has_cat = true; }

        if (has_cat && cat == kLOOK_UPSTREAM_ONLY)
            return find_iface_dir(pf, PINDIR_INPUT, g, ppint);
        if (has_cat && cat == kLOOK_DOWNSTREAM_ONLY)
            return find_iface_dir(pf, PINDIR_OUTPUT, g, ppint);

        HRESULT qhr;
        { tt::AppCall app; qhr = pf->QueryInterface(g, ppint); }
        if (qhr >= 0) return S_OK;
        if (!has_cat) {
            if (find_iface_dir(pf, PINDIR_OUTPUT, g, ppint) >= 0) return S_OK;
            return find_iface_dir(pf, PINDIR_INPUT, g, ppint);
        }
        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IPin_ *pin = nullptr;
        if (FindPin(pf, PINDIR_OUTPUT, pCategory, pType, FALSE, 0, &pin) < 0 || !pin)
            return E_NOINTERFACE;
        refs.hold(pin, rel_com);
        HRESULT hr = E_NOINTERFACE;
        if (tt_probe_com_slots(pin, { 6 })) {
            { tt::AppCall app; hr = pin->QueryInterface(g, ppint); }
            if (hr < 0) {
                IPin_ *peer = nullptr;
                HRESULT chr;
                { tt::AppCall app; chr = pin->ConnectedTo(&peer); }
                if (chr >= 0 && peer) {
                    refs.hold(peer, rel_com);
                    if (tt_probe_com_slots(peer, { 8 })) {
                        { tt::AppCall app; hr = peer->QueryInterface(g, ppint); }
                        if (hr < 0) {
                            PIN_INFO pi{};
                            HRESULT pihr;
                            { tt::AppCall app; pihr = peer->QueryPinInfo(&pi); }
                            if (pihr >= 0 && pi.pFilter) {
                                refs.hold(pi.pFilter, rel_com);
                                if (tt_probe_com_iface(pi.pFilter, 3, true)) {
                                    { tt::AppCall app; hr = pi.pFilter->QueryInterface(g, ppint); }
                                    if (hr < 0) hr = find_iface_dir(pi.pFilter, PINDIR_OUTPUT, g, ppint);
                                }
                                refs.undo(pi.pFilter);
                            }
                        }
                    }
                    refs.undo(peer);
                }
            }
        }
        refs.undo(pin);
        if (hr >= 0) return S_OK;
        return find_iface_dir(pf, PINDIR_INPUT, g, ppint);
    }

    static bool pin_matches_category(IPin_ *p, const GUID &want_cat)
    {
        if (!p || !tt_probe_com_iface(p, 3, true)) return false;
        tt::CallRefs refs;
        IKsPropertySet_ *ks = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = p->QueryInterface(IID_IKsPropertySet_, (void **)&ks); }
        if (qhr < 0 || !ks) return false;
        refs.hold(ks, [](void *x) { tt::com_release_safe(static_cast<IKsPropertySet_ *>(x)); });
        GUID got{};
        DWORD cb = sizeof(GUID);
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(ks, { 4 })) {
            tt::AppCall app;
            hr = ks->Get(AMPROPSETID_Pin_, 0 /* AMPROPERTY_PIN_CATEGORY */, nullptr, 0, &got, sizeof(got), &cb);
        }
        return hr >= 0 && got == want_cat;
    }

    static bool pin_matches_type(IPin_ *p, const GUID &want_type)
    {
        if (!p || !tt_probe_com_slots(p, { 12 })) return false;
        tt::CallRefs refs;
        IEnumMediaTypes_ *em = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = p->EnumMediaTypes(&em); }
        if (ehr < 0 || !em) return false;
        refs.hold(em, [](void *x) { tt::com_release_safe(static_cast<IEnumMediaTypes_ *>(x)); });
        if (!tt_probe_com_slots(em, { 3 })) return false;
        bool matched = false;
        for (;;) {
            AM_MEDIA_TYPE *mt = nullptr;
            HRESULT nhr;
            { tt::AppCall app; nhr = em->Next(1, &mt, nullptr); }
            if (nhr != S_OK || !mt) break;
            if (tt_mem_readable(mt, sizeof(*mt))) {
                refs.hold(mt, [](void *x) {
                    auto *m = static_cast<AM_MEDIA_TYPE *>(x);
                    safe_mt_free(m);
                    tt_CoTaskMemFree(m);
                });
                if (mt->majortype == want_type) matched = true;
                refs.undo(mt);
            }
            if (matched) break;
        }
        return matched;
    }

    HRESULT find_unconnected_downstream(IBaseFilter_ *flt, const GUID *pType, IPin_ **ppPin, int depth = 0)
    {
        if (!flt || depth > 32 || !tt_probe_com_slots(flt, { 10 })) return E_FAIL;
        if (FindPin(flt, PINDIR_OUTPUT, nullptr, pType, TRUE, 0, ppPin) >= 0) return S_OK;
        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IEnumPins_ *ep = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = flt->EnumPins(&ep); }
        if (ehr < 0 || !ep) return E_FAIL;
        refs.hold(ep, rel_com);
        if (!tt_probe_com_slots(ep, { 3 })) return E_FAIL;
        for (;;) {
            IPin_ *p = nullptr;
            HRESULT nhr;
            { tt::AppCall app; nhr = ep->Next(1, &p, nullptr); }
            if (nhr != S_OK || !p) break;
            refs.hold(p, rel_com);
            if (tt_probe_com_slots(p, { 6, 9 })) {
                PIN_DIRECTION d = PINDIR_INPUT;
                HRESULT qhr;
                { tt::AppCall app; qhr = p->QueryDirection(&d); }
                if (qhr >= 0 && d == PINDIR_OUTPUT) {
                    IPin_ *peer = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = p->ConnectedTo(&peer); }
                    if (chr >= 0 && peer) {
                        refs.hold(peer, rel_com);
                        if (tt_probe_com_slots(peer, { 8 })) {
                            PIN_INFO pi{};
                            HRESULT phr;
                            { tt::AppCall app; phr = peer->QueryPinInfo(&pi); }
                            if (phr >= 0 && pi.pFilter) {
                                refs.hold(pi.pFilter, rel_com);
                                HRESULT hr = find_unconnected_downstream(pi.pFilter, pType, ppPin, depth + 1);
                                refs.undo(pi.pFilter);
                                if (hr >= 0) return S_OK;
                            }
                        }
                        refs.undo(peer);
                    }
                }
            }
            refs.undo(p);
        }
        return E_FAIL;
    }

    HRESULT WINAPI RenderStream(const GUID *pCategory, const GUID *pType, tt::IUnknown *pSource,
                                IBaseFilter_ *pfCompressor, IBaseFilter_ *pfRenderer) override
    {
        if (!tt_probe_com_iface(pSource, 3, true)) return E_POINTER;
        if (pCategory && !tt_mem_readable(pCategory, sizeof(GUID))) return E_POINTER;
        if (pType && !tt_mem_readable(pType, sizeof(GUID))) return E_POINTER;
        if (pfCompressor && !tt_probe_com_iface(pfCompressor, 3, true)) return E_POINTER;
        if (pfRenderer && !tt_probe_com_iface(pfRenderer, 3, true)) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> g;
        HRESULT hr = ensure_graph(&g);
        if (hr < 0) return hr;

        GUID cat{};
        bool has_cat = false;
        if (pCategory) { memcpy(&cat, pCategory, sizeof(GUID)); has_cat = true; }
        bool used_smart_tee_preview = false;
        bool source_is_pin = false;

        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IPin_ *out_pin = nullptr;
        HRESULT pqhr;
        { tt::AppCall app; pqhr = pSource->QueryInterface(IID_IPin, (void **)&out_pin); }
        if (pqhr >= 0 && out_pin) {
            refs.hold(out_pin, rel_com);
            source_is_pin = true;
            if (!tt_probe_com_slots(out_pin, { 6 })) return E_NOINTERFACE;
            IPin_ *peer = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = out_pin->ConnectedTo(&peer); }
            if (chr >= 0 && peer) {
                refs.hold(peer, rel_com);
                if (has_cat) return E_INVALIDARG;
                IPin_ *next_out = nullptr;
                PIN_INFO pi{};
                HRESULT phr = E_FAIL;
                if (tt_probe_com_slots(peer, { 8 })) { tt::AppCall app; phr = peer->QueryPinInfo(&pi); }
                if (phr >= 0 && pi.pFilter) {
                    refs.hold(pi.pFilter, rel_com);
                    hr = find_unconnected_downstream(pi.pFilter, pType, &next_out);
                    refs.undo(pi.pFilter);
                } else {
                    hr = E_FAIL;
                }
                refs.undo(peer);
                refs.undo(out_pin);
                out_pin = next_out;
                if (!out_pin) return pType ? S_OK : E_FAIL;
                refs.hold(out_pin, rel_com);
            } else if (has_cat) {
                if (!pin_matches_category(out_pin, cat)) {
                    if (cat == PIN_CATEGORY_PREVIEW_ && pin_matches_category(out_pin, PIN_CATEGORY_CAPTURE_)) {
                        used_smart_tee_preview = true;
                    } else {
                        return E_INVALIDARG;
                    }
                }
            }
        } else if (!has_cat) {
            IBaseFilter_ *src_flt = nullptr;
            HRESULT fqhr;
            { tt::AppCall app; fqhr = pSource->QueryInterface(IID_IBaseFilter, (void **)&src_flt); }
            if (fqhr < 0 || !src_flt) return E_NOINTERFACE;
            refs.hold(src_flt, rel_com);
            hr = find_unconnected_downstream(src_flt, pType, &out_pin);
            refs.undo(src_flt);
            if (!out_pin) return pType ? S_OK : E_FAIL;
            refs.hold(out_pin, rel_com);
        } else {
            hr = FindPin(pSource, PINDIR_OUTPUT, pCategory, pType, TRUE, 0, &out_pin);
            if (hr >= 0 && out_pin) refs.hold(out_pin, rel_com);
            if (hr < 0 && cat == PIN_CATEGORY_PREVIEW_) {
                IPin_ *prev_pin = nullptr;
                if (FindPin(pSource, PINDIR_OUTPUT, &PIN_CATEGORY_PREVIEW_, pType, FALSE, 0, &prev_pin) >= 0 && prev_pin) {
                    tt::com_release_safe(prev_pin);
                    return E_FAIL;
                }
            }
            if (hr < 0 && (cat == PIN_CATEGORY_PREVIEW_ || cat == PIN_CATEGORY_CAPTURE_)) {
                /* If no unconnected pin matched the requested category, check for a capture pin
                 * (either unconnected for preview fallback, or already connected to a SmartTee). */
                IPin_ *cap_pin = nullptr;
                if (FindPin(pSource, PINDIR_OUTPUT, &PIN_CATEGORY_CAPTURE_, pType, FALSE, 0, &cap_pin) >= 0 && cap_pin) {
                    refs.hold(cap_pin, rel_com);
                    IPin_ *peer = nullptr;
                    HRESULT chr = E_FAIL;
                    if (tt_probe_com_slots(cap_pin, { 6 })) { tt::AppCall app; chr = cap_pin->ConnectedTo(&peer); }
                    if (chr >= 0 && peer) {
                        refs.hold(peer, rel_com);
                        PIN_INFO pi{};
                        HRESULT phr = E_FAIL;
                        if (tt_probe_com_slots(peer, { 8 })) { tt::AppCall app; phr = peer->QueryPinInfo(&pi); }
                        if (phr >= 0 && pi.pFilter) {
                            refs.hold(pi.pFilter, rel_com);
                            GUID peer_clsid{};
                            HRESULT ghr = E_FAIL;
                            if (tt_probe_com_slots(pi.pFilter, { 3 })) { tt::AppCall app; ghr = pi.pFilter->GetClassID(&peer_clsid); }
                            if (ghr >= 0 && peer_clsid == CLSID_SmartTee && tt_probe_com_slots(pi.pFilter, { 11 })) {
                                const WCHAR *want_pin = (cat == PIN_CATEGORY_PREVIEW_) ? DSW("Preview") : DSW("Capture");
                                IPin_ *st_out = nullptr;
                                HRESULT fhr;
                                { tt::AppCall app; fhr = pi.pFilter->FindPin(want_pin, &st_out); }
                                if (fhr >= 0 && st_out) {
                                    refs.hold(st_out, rel_com);
                                    IPin_ *st_peer = nullptr;
                                    HRESULT schr = E_FAIL;
                                    if (tt_probe_com_slots(st_out, { 6 })) { tt::AppCall app; schr = st_out->ConnectedTo(&st_peer); }
                                    if (schr >= 0 && st_peer) {
                                        tt::com_release_safe(st_peer);
                                        return E_INVALIDARG;
                                    }
                                    out_pin = st_out;
                                    if (cat == PIN_CATEGORY_PREVIEW_) used_smart_tee_preview = true;
                                }
                            }
                            refs.undo(pi.pFilter);
                        }
                        refs.undo(peer);
                    } else if (cat == PIN_CATEGORY_PREVIEW_) {
                        out_pin = cap_pin;
                        cap_pin = nullptr;
                        used_smart_tee_preview = true;
                    }
                    if (cap_pin) refs.undo(cap_pin);
                }
            }
            if (!out_pin) return E_INVALIDARG;
        }

        /* If rendering a capture pin (or preview via capture pin) directly from a pin or from a
         * capture filter without a dedicated preview pin, interpose CLSID_SmartTee. */
        if (has_cat && (cat == PIN_CATEGORY_CAPTURE_ || used_smart_tee_preview)) {
            bool has_dedicated_preview = false;
            if (!source_is_pin) {
                IPin_ *has_prev = nullptr;
                has_dedicated_preview = (FindPin(pSource, PINDIR_OUTPUT, &PIN_CATEGORY_PREVIEW_, pType, FALSE, 0, &has_prev) >= 0 && has_prev);
                tt::com_release_safe(has_prev);
            }
            bool already_tee = false;
            PIN_INFO pi{};
            HRESULT phr = E_FAIL;
            if (tt_probe_com_slots(out_pin, { 8 })) { tt::AppCall app; phr = out_pin->QueryPinInfo(&pi); }
            if (phr >= 0 && pi.pFilter) {
                refs.hold(pi.pFilter, rel_com);
                GUID fc{};
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_slots(pi.pFilter, { 3 })) { tt::AppCall app; ghr = pi.pFilter->GetClassID(&fc); }
                if (ghr >= 0 && fc == CLSID_SmartTee) already_tee = true;
                refs.undo(pi.pFilter);
            }
            if (!already_tee && !has_dedicated_preview && pin_matches_category(out_pin, PIN_CATEGORY_CAPTURE_)) {
                IBaseFilter_ *tee = nullptr;
                if (co_create_helper(CLSID_SmartTee, IID_IBaseFilter, (void **)&tee) >= 0 && tee) {
                    refs.hold(tee, rel_com);
                    if (g->AddFilter(tee, DSW("Smart Tee")) >= 0) {
                        IPin_ *tee_in = nullptr;
                        IPin_ *tee_out = nullptr;
                        const WCHAR *want_pin = used_smart_tee_preview ? DSW("Preview") : DSW("Capture");
                        bool ok_tee = false;
                        if (tee->FindPin(DSW("Input"), &tee_in) >= 0 && tee_in) {
                            refs.hold(tee_in, rel_com);
                            if (tee->FindPin(want_pin, &tee_out) >= 0 && tee_out) {
                                refs.hold(tee_out, rel_com);
                                if (g->Connect(out_pin, tee_in) >= 0) {
                                    refs.undo(out_pin);
                                    out_pin = tee_out;
                                    ok_tee = true;
                                } else {
                                    refs.undo(tee_out);
                                }
                            }
                            refs.undo(tee_in);
                        }
                        if (!ok_tee) g->RemoveFilter(tee);
                    }
                    refs.undo(tee);
                }
            }
        }
        if (pfCompressor) {
            IPin_ *comp_in = nullptr;
            if (FindPin(pfCompressor, PINDIR_INPUT, nullptr, nullptr, TRUE, 0, &comp_in) >= 0 && comp_in) {
                refs.hold(comp_in, rel_com);
                hr = g->Connect(out_pin, comp_in);
                refs.undo(comp_in);
                if (hr < 0) return E_FAIL;
                refs.undo(out_pin);
                out_pin = nullptr;
                hr = FindPin(pfCompressor, PINDIR_OUTPUT, nullptr, nullptr, TRUE, 0, &out_pin);
                if (hr < 0 || !out_pin) return hr < 0 ? hr : E_FAIL;
                refs.hold(out_pin, rel_com);
            }
        }
        if (pfRenderer) {
            IPin_ *rend_in = nullptr;
            hr = FindPin(pfRenderer, PINDIR_INPUT, nullptr, nullptr, TRUE, 0, &rend_in);
            if (hr >= 0 && rend_in) {
                refs.hold(rend_in, rel_com);
                hr = g->Connect(out_pin, rend_in);
                refs.undo(rend_in);
            }
        } else {
            hr = g->Render(out_pin);
        }
        if (hr >= 0 && used_smart_tee_preview) return (HRESULT)0x0004027E; /* VFW_S_NOPREVIEWPIN */
        if (hr == (HRESULT)0x00040242 /* VFW_S_PARTIAL_RENDER */ && pfRenderer) return S_OK;
        return hr;
    }

    HRESULT WINAPI ControlStream(const GUID *, const GUID *, IBaseFilter_ *, REFERENCE_TIME *, REFERENCE_TIME *, WORD, WORD) override
    {
        return S_OK;
    }

    HRESULT WINAPI AllocCapFile(const WCHAR *lpstr, ULONGLONG dwlSize) override
    {
        (void)dwlSize;
        if (!lpstr) return E_POINTER;
        std::u16string s;
        if (!safe_read_wstr(lpstr, 4096, &s)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI CopyCaptureFile(WCHAR *lpwstrOld, WCHAR *lpwstrNew, int, tt::IUnknown *pCallback) override
    {
        if (!lpwstrOld || !lpwstrNew) return E_POINTER;
        std::u16string a, b;
        if (!safe_read_wstr(lpwstrOld, 4096, &a) || !safe_read_wstr(lpwstrNew, 4096, &b)) return E_POINTER;
        if (pCallback && !tt_probe_com_iface(pCallback, 4, true)) return E_POINTER;
        typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *gfs_t)(HANDLE, LONGLONG *);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        typedef DWORD (WINAPI *gle_t)(void);
        auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
        auto rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
        auto wf = (wf_t)tt_builtin_lookup("kernel32", "WriteFile");
        auto gfs = (gfs_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
        auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
        auto gle = (gle_t)tt_builtin_lookup("kernel32", "GetLastError");
        if (!cf || !rf || !wf || !ch) return E_FAIL;
        HANDLE hsrc = cf((const WCHAR *)a.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
        if (hsrc == INVALID_HANDLE_VALUE) {
            DWORD err = gle ? gle() : 2u;
            return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        auto close_h = [](void *h) {
            auto fn = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle");
            if (fn && h && h != INVALID_HANDLE_VALUE) fn((HANDLE)h);
        };
        tt::CallRefs hrefs;
        hrefs.hold(hsrc, close_h);
        LONGLONG total = 0;
        if (gfs) gfs(hsrc, &total);
        HANDLE hdst = cf((const WCHAR *)b.c_str(), 0x40000000u /* GENERIC_WRITE */, 0u, nullptr, 2u /* CREATE_ALWAYS */, 0x80u, nullptr);
        if (hdst == INVALID_HANDLE_VALUE) {
            DWORD err = gle ? gle() : 5u;
            return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        hrefs.hold(hdst, close_h);
        IAMCopyCapProg_ds *cb = nullptr;
        if (pCallback && tt_probe_com_iface(pCallback, 4, true))
            cb = static_cast<IAMCopyCapProg_ds *>(pCallback);
        BYTE buf[4096];
        LONGLONG copied = 0;
        HRESULT hr = S_OK;
        for (;;) {
            DWORD rd = 0;
            if (!rf(hsrc, buf, sizeof(buf), &rd, nullptr)) { hr = E_FAIL; break; }
            if (rd == 0) break;
            DWORD wr = 0;
            if (!wf(hdst, buf, rd, &wr, nullptr) || wr != rd) { hr = E_FAIL; break; }
            copied += wr;
            if (cb && total > 0) {
                int pct = (int)((copied * 100LL) / total);
                if (pct > 100) pct = 100;
                HRESULT chr = S_OK;
                { tt::AppCall ac; chr = cb->Progress(pct); }
                if (chr < 0) { hr = chr; break; }
            }
        }
        if (hr == S_OK && cb && total == 0) {
            HRESULT chr = S_OK;
            { tt::AppCall ac; chr = cb->Progress(100); }
            if (chr < 0) hr = chr;
        }
        return hr;
    }

    HRESULT WINAPI FindPin(tt::IUnknown *pSource, PIN_DIRECTION pindir, const GUID *pCategory, const GUID *pType,
                           BOOL fUnconnected, int num, IPin_ **ppPin) override
    {
        if (!ppPin || !tt_mem_writable(ppPin, sizeof(*ppPin))) return E_POINTER;
        *ppPin = nullptr;
        if (!tt_probe_com_iface(pSource, 3, true)) return E_POINTER;
        if (pCategory && !tt_mem_readable(pCategory, sizeof(GUID))) return E_POINTER;
        if (pType && !tt_mem_readable(pType, sizeof(GUID))) return E_POINTER;
        GUID want_cat{}, want_type{};
        if (pCategory) memcpy(&want_cat, pCategory, sizeof(GUID));
        if (pType) memcpy(&want_type, pType, sizeof(GUID));
        auto rel_com = [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); };
        tt::CallRefs refs;
        IBaseFilter_ *flt = nullptr;
        HRESULT fqhr;
        { tt::AppCall app; fqhr = pSource->QueryInterface(IID_IBaseFilter, (void **)&flt); }
        if (fqhr < 0 || !flt) return E_NOINTERFACE;
        refs.hold(flt, rel_com);
        if (!tt_probe_com_slots(flt, { 10 })) return E_NOINTERFACE;
        IEnumPins_ *ep = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = flt->EnumPins(&ep); }
        refs.undo(flt);
        if (hr < 0 || !ep) return E_FAIL;
        refs.hold(ep, rel_com);
        if (!tt_probe_com_slots(ep, { 3 })) return E_FAIL;
        int idx = 0;
        for (;;) {
            IPin_ *p = nullptr;
            HRESULT nhr;
            { tt::AppCall app; nhr = ep->Next(1, &p, nullptr); }
            if (nhr != S_OK || !p) break;
            refs.hold(p, rel_com);
            if (tt_probe_com_slots(p, { 9 })) {
                PIN_DIRECTION d = PINDIR_INPUT;
                HRESULT qhr;
                { tt::AppCall app; qhr = p->QueryDirection(&d); }
                if (qhr >= 0 && d == pindir) {
                    bool ok = true;
                    if (fUnconnected) {
                        IPin_ *peer = nullptr;
                        HRESULT chr = E_FAIL;
                        if (tt_probe_com_slots(p, { 6 })) { tt::AppCall app; chr = p->ConnectedTo(&peer); }
                        if (chr >= 0 && peer) { tt::com_release_safe(peer); ok = false; }
                    }
                    if (ok && pCategory && !pin_matches_category(p, want_cat)) ok = false;
                    if (ok && pType && !pin_matches_type(p, want_type)) ok = false;
                    if (ok && idx++ == num) {
                        refs.give(p);
                        *ppPin = p;
                        return S_OK;
                    }
                }
            }
            refs.undo(p);
        }
        return E_FAIL;
    }
};

HRESULT WINAPI CaptureGraphBuilder1TearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI CaptureGraphBuilder1TearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI CaptureGraphBuilder1TearOff::Release() { return owner_->Release(); }
HRESULT WINAPI CaptureGraphBuilder1TearOff::SetFiltergraph(IGraphBuilder_ *pfg) { return owner_->SetFiltergraph(pfg); }
HRESULT WINAPI CaptureGraphBuilder1TearOff::GetFiltergraph(IGraphBuilder_ **ppfg) { return owner_->GetFiltergraph(ppfg); }
HRESULT WINAPI CaptureGraphBuilder1TearOff::SetOutputFileName(const GUID *t, const WCHAR *f, IBaseFilter_ **pf, IFileSinkFilter_ **ps)
{
    return owner_->SetOutputFileName(t, f, pf, ps);
}
HRESULT WINAPI CaptureGraphBuilder1TearOff::FindInterface(const GUID *cat, IBaseFilter_ *pf, const GUID &riid, void **pp)
{
    return owner_->FindInterface(cat, nullptr, pf, riid, pp);
}
HRESULT WINAPI CaptureGraphBuilder1TearOff::RenderStream(const GUID *cat, tt::IUnknown *src, IBaseFilter_ *comp, IBaseFilter_ *rend)
{
    return owner_->RenderStream(cat, nullptr, src, comp, rend);
}
HRESULT WINAPI CaptureGraphBuilder1TearOff::ControlStream(const GUID *cat, IBaseFilter_ *f, REFERENCE_TIME *st, REFERENCE_TIME *sp, WORD sc, WORD ec)
{
    return owner_->ControlStream(cat, nullptr, f, st, sp, sc, ec);
}
HRESULT WINAPI CaptureGraphBuilder1TearOff::AllocCapFile(const WCHAR *s, ULONGLONG sz) { return owner_->AllocCapFile(s, sz); }
HRESULT WINAPI CaptureGraphBuilder1TearOff::CopyCaptureFile(WCHAR *a, WCHAR *b, int esc, tt::IUnknown *cb) { return owner_->CopyCaptureFile(a, b, esc, cb); }

/* ================================================================== qasf: DMOWrapperFilter & WMAsfReader */

class DmoWrapperFilter;
class DmoWrapperInitTearOff final : public IDMOWrapperFilter_ {
public:
    DmoWrapperFilter *owner_;
    explicit DmoWrapperInitTearOff(DmoWrapperFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Init(const GUID &clsid, const GUID &category) override;
};

class DmoWrapperMediaObjectTearOff final : public IMediaObject_ {
public:
    DmoWrapperFilter *owner_;
    explicit DmoWrapperMediaObjectTearOff(DmoWrapperFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    std::shared_ptr<IMediaObject_> snap();
    HRESULT WINAPI GetStreamCount(DWORD *a, DWORD *b) override { auto d = snap(); return d ? d->GetStreamCount(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI GetInputStreamInfo(DWORD a, DWORD *b) override { auto d = snap(); return d ? d->GetInputStreamInfo(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI GetOutputStreamInfo(DWORD a, DWORD *b) override { auto d = snap(); return d ? d->GetOutputStreamInfo(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI GetInputType(DWORD a, DWORD b, AM_MEDIA_TYPE *c) override { auto d = snap(); return d ? d->GetInputType(a, b, c) : E_UNEXPECTED; }
    HRESULT WINAPI GetOutputType(DWORD a, DWORD b, AM_MEDIA_TYPE *c) override { auto d = snap(); return d ? d->GetOutputType(a, b, c) : E_UNEXPECTED; }
    HRESULT WINAPI SetInputType(DWORD a, const AM_MEDIA_TYPE *b, DWORD c) override { auto d = snap(); return d ? d->SetInputType(a, b, c) : E_UNEXPECTED; }
    HRESULT WINAPI SetOutputType(DWORD a, const AM_MEDIA_TYPE *b, DWORD c) override { auto d = snap(); return d ? d->SetOutputType(a, b, c) : E_UNEXPECTED; }
    HRESULT WINAPI GetInputCurrentType(DWORD a, AM_MEDIA_TYPE *b) override { auto d = snap(); return d ? d->GetInputCurrentType(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI GetOutputCurrentType(DWORD a, AM_MEDIA_TYPE *b) override { auto d = snap(); return d ? d->GetOutputCurrentType(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI GetInputSizeInfo(DWORD a, DWORD *b, DWORD *c, DWORD *e) override { auto d = snap(); return d ? d->GetInputSizeInfo(a, b, c, e) : E_UNEXPECTED; }
    HRESULT WINAPI GetOutputSizeInfo(DWORD a, DWORD *b, DWORD *c) override { auto d = snap(); return d ? d->GetOutputSizeInfo(a, b, c) : E_UNEXPECTED; }
    HRESULT WINAPI GetInputMaxLatency(DWORD a, REFERENCE_TIME *b) override { auto d = snap(); return d ? d->GetInputMaxLatency(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI SetInputMaxLatency(DWORD a, REFERENCE_TIME b) override { auto d = snap(); return d ? d->SetInputMaxLatency(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI Flush() override { auto d = snap(); return d ? d->Flush() : E_UNEXPECTED; }
    HRESULT WINAPI Discontinuity(DWORD a) override { auto d = snap(); return d ? d->Discontinuity(a) : E_UNEXPECTED; }
    HRESULT WINAPI AllocateStreamingResources() override { auto d = snap(); return d ? d->AllocateStreamingResources() : E_UNEXPECTED; }
    HRESULT WINAPI FreeStreamingResources() override { auto d = snap(); return d ? d->FreeStreamingResources() : E_UNEXPECTED; }
    HRESULT WINAPI GetInputStatus(DWORD a, DWORD *b) override { auto d = snap(); return d ? d->GetInputStatus(a, b) : E_UNEXPECTED; }
    HRESULT WINAPI ProcessInput(DWORD a, IMediaBuffer_ *b, DWORD c, REFERENCE_TIME e, REFERENCE_TIME f) override { auto d = snap(); return d ? d->ProcessInput(a, b, c, e, f) : E_UNEXPECTED; }
    HRESULT WINAPI ProcessOutput(DWORD a, DWORD b, DMO_OUTPUT_DATA_BUFFER_ *c, DWORD *e) override { auto d = snap(); return d ? d->ProcessOutput(a, b, c, e) : E_UNEXPECTED; }
    HRESULT WINAPI Lock(LONG a) override { auto d = snap(); return d ? d->Lock(a) : E_UNEXPECTED; }
};

class DmoWrapperResizerPropsTearOff final : public IWMResizerProps_ {
public:
    DmoWrapperFilter *owner_;
    explicit DmoWrapperResizerPropsTearOff(DmoWrapperFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    std::shared_ptr<IWMResizerProps_> snap();
    HRESULT WINAPI SetResizerQuality(LONG q) override { auto r = snap(); return r ? r->SetResizerQuality(q) : E_UNEXPECTED; }
    HRESULT WINAPI SetInterlaceMode(LONG m) override { auto r = snap(); return r ? r->SetInterlaceMode(m) : E_UNEXPECTED; }
    HRESULT WINAPI SetClipRegion(LONG a, LONG b, LONG c, LONG d) override { auto r = snap(); return r ? r->SetClipRegion(a, b, c, d) : E_UNEXPECTED; }
    HRESULT WINAPI SetFullCropRegion(LONG a, LONG b, LONG c, LONG d, LONG e, LONG f, LONG g, LONG h) override { auto r = snap(); return r ? r->SetFullCropRegion(a, b, c, d, e, f, g, h) : E_UNEXPECTED; }
    HRESULT WINAPI GetFullCropRegion(LONG *a, LONG *b, LONG *c, LONG *d, LONG *e, LONG *f, LONG *g, LONG *h) override { auto r = snap(); return r ? r->GetFullCropRegion(a, b, c, d, e, f, g, h) : E_UNEXPECTED; }
};

/* Lightweight IMediaBuffer_ wrapper over an IMediaSample_ for DMOWrapperFilter streaming. */
class DmoSampleBuffer final : public IMediaBuffer_ {
    static constexpr GUID kIID_IMediaBuffer_ = { 0x59eff8b9, 0x938c, 0x4a26, { 0x82,0xf2,0x95,0xcb,0x84,0xcd,0xc8,0x37 } };
    LONG refs_ = 1;
    IMediaSample_ *sample_;
    DWORD len_;
public:
    DmoSampleBuffer(IMediaSample_ *s, DWORD init_len) : sample_(s), len_(init_len) { tt::com_addref_safe(sample_); }
    ~DmoSampleBuffer() { tt::com_release_safe(sample_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *g = tt_refiid_ptr(iid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_POINTER;
        if (*g == IID_IUnknown || *g == kIID_IMediaBuffer_) {
            AddRef();
            *out = static_cast<IMediaBuffer_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    ULONG WINAPI Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI SetLength(DWORD cbLength) override
    {
        if (!sample_ || !tt_probe_com_slots(sample_, { 4 })) return E_UNEXPECTED;
        LONG max_sz;
        { tt::AppCall app; max_sz = sample_->GetSize(); }
        if (max_sz < 0 || cbLength > (DWORD)max_sz) return E_INVALIDARG;
        len_ = cbLength;
        return S_OK;
    }
    HRESULT WINAPI GetMaxLength(DWORD *pcbMaxLength) override
    {
        if (!pcbMaxLength || !tt_mem_writable(pcbMaxLength, sizeof(DWORD))) return E_POINTER;
        if (!sample_ || !tt_probe_com_slots(sample_, { 4 })) { *pcbMaxLength = 0; return E_UNEXPECTED; }
        LONG sz;
        { tt::AppCall app; sz = sample_->GetSize(); }
        *pcbMaxLength = sz > 0 ? (DWORD)sz : 0;
        return S_OK;
    }
    HRESULT WINAPI GetBufferAndLength(BYTE **ppBuffer, DWORD *pcbLength) override
    {
        if (!ppBuffer && !pcbLength) return E_POINTER;
        if (ppBuffer && !tt_mem_writable(ppBuffer, sizeof(BYTE *))) return E_POINTER;
        if (pcbLength && !tt_mem_writable(pcbLength, sizeof(DWORD))) return E_POINTER;
        if (ppBuffer) *ppBuffer = nullptr;
        if (pcbLength) *pcbLength = 0;
        if (!sample_) return E_UNEXPECTED;
        if (ppBuffer) {
            if (!tt_probe_com_slots(sample_, { 3 })) return E_UNEXPECTED;
            BYTE *ptr = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = sample_->GetPointer(&ptr); }
            if (hr < 0) return hr;
            *ppBuffer = ptr;
        }
        if (pcbLength) *pcbLength = len_;
        return S_OK;
    }
    DWORD length() const { return len_; }
};

class DmoWrapperPersistStreamTearOff final : public IPersistStream_ {
public:
    DmoWrapperFilter *owner_;
    explicit DmoWrapperPersistStreamTearOff(DmoWrapperFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        *id = CLSID_DMOWrapperFilter;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pStm) override;
    HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) override;
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(*pcbSize))) return E_POINTER;
        *pcbSize = 2 * sizeof(GUID);
        return S_OK;
    }
};

class DmoWrapperFilter final : public SafeBaseFilter {
public:
    DmoWrapperInitTearOff init_{ this };
    DmoWrapperMediaObjectTearOff mo_tearoff_{ this };
    DmoWrapperResizerPropsTearOff rp_tearoff_{ this };
    DmoWrapperPersistStreamTearOff ps_tearoff_{ this };
    tt::IUnknown *inner_unk_ = nullptr; /* non-delegating IUnknown when DMO is aggregated */
    std::shared_ptr<IMediaObject_> dmo_;
    std::shared_ptr<IWMResizerProps_> rp_;
    GUID dmo_clsid_ = GUID_NULL_;
    GUID dmo_cat_ = GUID_NULL_;
    bool flushing_ = false;
    bool eos_ = false;
    unsigned stop_gen_ = 0;   /* Stop calls: a Receive or EndOfStream that began before the last one ends */
    uint32_t snap_inflight_ = 0;
    pthread_mutex_t state_lock_;

    DmoWrapperFilter() : SafeBaseFilter(CLSID_DMOWrapperFilter)
    {
        /* Recursive like BaseFilter::lock_/stream_lock_ so re-entrant guest COM calls inside Stop/Pause/Run cannot self-deadlock. */
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&state_lock_, &a);
        pthread_mutexattr_destroy(&a);
    }

    struct OutPinSnap {
        DWORD idx;
        IPin_ *peer;
        IMemInputPin_ *input;
        IMemAllocator_ *alloc;
    };
    /* may a call that began at stop generation `gen` go on (lock_ held)? */
    HRESULT gate_locked(unsigned gen, bool input) const
    {
        if (state_ == State_Stopped || gen != stop_gen_) return VFW_E_WRONG_STATE;
        if (flushing_) return S_FALSE;
        return input && eos_ ? VFW_E_SAMPLE_REJECTED_EOS : S_OK;
    }
    HRESULT gate(unsigned gen, bool input) { tt::ScopedLock l(lock_); return gate_locked(gen, input); }
    static void snap_over(void *self)
    {
        DmoWrapperFilter *f = static_cast<DmoWrapperFilter *>(self);
        tt::ScopedLock l(f->lock_);
        if (--f->snap_inflight_ == 0) f->cond_broadcast();
    }
    /* Lock order: state_lock_ -> stream_lock_ -> lock_.
     * Copies raw output pin pointers under lock_ while bumping snap_inflight_,
     * acquires COM refs outside lock_ (avoiding re-entrancy deadlocks), then
     * decrements snap_inflight_ and wakes any DmoOutPin::Disconnect() draining
     * before it releases detached pin/allocator refs. `refs` holds the references. */
    std::vector<OutPinSnap> snap_outputs(tt::CallRefs &refs, DWORD *out_count)
    {
        std::vector<OutPinSnap> res;
        DWORD nout = 0;
        {
            tt::ScopedLock l(lock_);
            snap_inflight_++;
            for (ds::BasePin *p : pins_) {
                if (p->dir_ == PINDIR_OUTPUT) {
                    auto *op = static_cast<ds::OutputPin *>(p);
                    res.push_back(OutPinSnap{ nout++, op->peer_, op->input_, op->alloc_ });
                }
            }
        }
        {
            tt_unwind_entry u(this, snap_over);
            for (auto &s : res) {
                if (s.peer) { s.peer->AddRef(); refs.hold(s.peer); }
                if (s.input) { s.input->AddRef(); refs.hold(s.input); }
                if (s.alloc) { s.alloc->AddRef(); refs.hold(s.alloc); }
            }
        }
        snap_over(this);
        if (out_count) *out_count = nout;
        return res;
    }

    /* Helper called with state_lock_ held by Pause() and Run(). */
    HRESULT pause_locked()
    {
        {
            tt::ScopedLock l(lock_);
            if (!dmo_ && !inner_unk_) return E_FAIL;
            if (state_ == State_Paused) return S_OK;
            if (state_ != State_Stopped) {
                state_ = State_Paused;
                cond_broadcast();
                return S_OK;
            }
        }
        HRESULT hr = with_dmo([](IMediaObject_ *mo) { return mo->AllocateStreamingResources(); });
        if (hr < 0) return hr;
        /* Commit output allocators before exposing State_Paused so an immediate
         * Receive() sees committed output allocators; roll back on failure. */
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, nullptr);
        size_t committed = 0;
        HRESULT commit_hr = S_OK;
        for (; committed < outs.size(); ++committed) {
            if (outs[committed].alloc) {
                commit_hr = outs[committed].alloc->Commit();
                if (commit_hr < 0) break;
            }
        }
        if (commit_hr < 0) {
            for (size_t j = 0; j < committed; ++j)
                if (outs[j].alloc) outs[j].alloc->Decommit();
            with_dmo([](IMediaObject_ *mo) { mo->FreeStreamingResources(); return S_OK; });
            return commit_hr;
        }
        {
            tt::ScopedLock l(lock_);
            state_ = State_Paused;
            flushing_ = false;
            eos_ = false;
            cond_broadcast();
        }
        return S_OK;
    }

    /* Override Stop/Pause/Run directly: serialize transitions under state_lock_,
     * do NOT commit/decommit input pin allocator (upstream owns it), propagate
     * AllocateStreamingResources()/Commit() failures without changing state, and
     * call Flush() + FreeStreamingResources() on Stop() after synchronizing with
     * a Receive() that is in the DMO via stream_lock_. */
    HRESULT WINAPI Stop() override
    {
        tt::UnwindLock sl(state_lock_);
        {
            tt::ScopedLock l(lock_);
            if (!dmo_ && !inner_unk_) return E_FAIL;
            if (state_ == State_Stopped) return S_OK;
            state_ = State_Stopped;   /* now: an exception below must not leave the filter half stopped */
            stop_gen_++;
            flushing_ = false;
            eos_ = false;
            cond_broadcast();
        }
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, nullptr);
        for (auto &s : outs) if (s.alloc) s.alloc->Decommit();

        /* A Receive in progress ends at its next gate(). Only the DMO's calls are waited for (stream_lock_), not a
         * downstream Receive: that one can be waiting for this Stop. */
        {
            tt::UnwindLock stl(stream_lock_);
            with_dmo([](IMediaObject_ *mo) {
                mo->Flush();
                mo->FreeStreamingResources();
                return S_OK;
            });
        }
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::UnwindLock sl(state_lock_);
        return pause_locked();
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        tt::UnwindLock sl(state_lock_);
        bool need_pause = false;
        {
            tt::ScopedLock l(lock_);
            if (!dmo_ && !inner_unk_) return E_FAIL;
            if (state_ == State_Running) { start_ = start; return S_OK; }
            need_pause = (state_ == State_Stopped);
        }
        if (need_pause) {
            HRESULT hr = pause_locked();
            if (hr < 0) return hr;
        }
        {
            tt::ScopedLock l(lock_);
            start_ = start;
            state_ = State_Running;
            cond_broadcast();
        }
        return S_OK;
    }
    /* Called without stream_lock_; acquires stream_lock_ strictly around DMO calls so downstream
     * GetBuffer() / Receive() never run under stream_lock_ (avoiding AB-BA deadlock with Stop()). */
    HRESULT drain_outputs(const std::vector<OutPinSnap> &outs, DWORD nout, unsigned gen)
    {
        if (nout == 0) return S_OK;
        constexpr DWORD DMO_PROCESS_OUTPUT_DISCARD_WHEN_NO_BUFFER_ = 0x00000001u;
        constexpr DWORD DMO_OUTPUT_DATA_BUFFERF_SYNCPOINT_  = 0x00000001u;
        constexpr DWORD DMO_OUTPUT_DATA_BUFFERF_TIME_       = 0x00000002u;
        constexpr DWORD DMO_OUTPUT_DATA_BUFFERF_TIMELENGTH_ = 0x00000004u;
        constexpr DWORD DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE_ = 0x01000000u;
        for (int iter = 0; iter < 64; ++iter) {
            if (HRESULT ghr = gate(gen, false); ghr != S_OK) return ghr;
            tt::CallRefs refs;   /* the samples and their wrappers */
            std::vector<IMediaSample_ *> samples(nout, nullptr);
            std::vector<DmoSampleBuffer *> wrappers(nout, nullptr);
            std::vector<DMO_OUTPUT_DATA_BUFFER_> bufs(nout);
            memset(bufs.data(), 0, nout * sizeof(DMO_OUTPUT_DATA_BUFFER_));

            HRESULT alloc_hr = S_OK;
            for (DWORD i = 0; i < nout; ++i) {
                if (outs[i].input && outs[i].alloc) {
                    alloc_hr = outs[i].alloc->GetBuffer(&samples[i], nullptr, nullptr, 0);
                    if (alloc_hr < 0 || !samples[i]) {
                        if (alloc_hr >= 0) alloc_hr = E_FAIL;
                        break;
                    }
                    refs.hold(samples[i]);
                    AM_MEDIA_TYPE *dyn_mt = nullptr;
                    if (samples[i]->GetMediaType(&dyn_mt) == S_OK && dyn_mt) {
                        HRESULT st_hr;
                        refs.hold(dyn_mt, [](void *m) { ds::mt_delete(static_cast<AM_MEDIA_TYPE *>(m)); });
                        {
                            tt::UnwindLock stl(stream_lock_);
                            if ((st_hr = gate(gen, false)) == S_OK)
                                st_hr = with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(i, dyn_mt, 0); });
                        }
                        if (st_hr != S_OK) {
                            alloc_hr = (st_hr < 0 || st_hr == S_FALSE) ? st_hr : VFW_E_TYPE_NOT_ACCEPTED;
                            break;
                        }
                    }
                    wrappers[i] = new (std::nothrow) DmoSampleBuffer(samples[i], 0);
                    if (!wrappers[i]) { alloc_hr = E_OUTOFMEMORY; break; }
                    refs.hold(wrappers[i]);
                    bufs[i].pBuffer = wrappers[i];
                }
            }
            if (alloc_hr != S_OK) return alloc_hr;

            DWORD status = 0;
            HRESULT po_hr;
            {
                tt::UnwindLock stl(stream_lock_);
                if ((po_hr = gate(gen, false)) != S_OK) return po_hr;
                po_hr = with_dmo([&](IMediaObject_ *mo) {
                    return mo->ProcessOutput(DMO_PROCESS_OUTPUT_DISCARD_WHEN_NO_BUFFER_, nout, bufs.data(), &status);
                });
            }

            bool more = false;
            HRESULT deliver_hr = S_OK;
            if (po_hr >= 0) {
                for (DWORD i = 0; i < nout; ++i) {
                    if (!samples[i] || !wrappers[i] || !outs[i].input) continue;
                    if (bufs[i].dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE_) more = true;
                    DWORD out_len = wrappers[i]->length();
                    if (out_len == 0) continue;
                    samples[i]->SetActualDataLength((LONG)out_len);
                    samples[i]->SetSyncPoint((bufs[i].dwStatus & DMO_OUTPUT_DATA_BUFFERF_SYNCPOINT_) != 0);
                    if (bufs[i].dwStatus & DMO_OUTPUT_DATA_BUFFERF_TIME_) {
                        REFERENCE_TIME t0 = bufs[i].rtTimestamp;
                        REFERENCE_TIME t1 = (bufs[i].dwStatus & DMO_OUTPUT_DATA_BUFFERF_TIMELENGTH_)
                            ? (t0 + bufs[i].rtTimelength) : (t0 + 1);
                        samples[i]->SetTime(&t0, (bufs[i].dwStatus & DMO_OUTPUT_DATA_BUFFERF_TIMELENGTH_) ? &t1 : nullptr);
                    } else {
                        samples[i]->SetTime(nullptr, nullptr);
                    }
                    HRESULT rhr = gate(gen, false);
                    if (rhr == S_OK) rhr = outs[i].input->Receive(samples[i]);
                    if (rhr != S_OK && deliver_hr == S_OK) deliver_hr = rhr;
                }
            }
            if (deliver_hr != S_OK) return deliver_hr;
            if (po_hr < 0 || !more) break;
        }
        return S_OK;
    }
    HRESULT receive(ds::InputPin *pin, IMediaSample_ *sample) override
    {
        if (!pin || !sample || !tt_probe_com_slots(sample, { 3, 4, 5, 7, 11, 15 })) return E_POINTER;
        DWORD in_idx = 0;
        DWORD nout = 0;
        unsigned gen;
        {
            tt::ScopedLock l(lock_);
            gen = stop_gen_;
            if (HRESULT ghr = gate_locked(gen, true); ghr != S_OK) return ghr;
            for (ds::BasePin *p : pins_) {
                if (p == pin) break;
                if (p->dir_ == PINDIR_INPUT) in_idx++;
            }
        }
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, &nout);

        HRESULT hr = S_OK;
        DmoSampleBuffer *in_buf = nullptr;
        HRESULT dhr;
        { tt::AppCall app; dhr = sample->IsDiscontinuity(); }
        if (dhr == S_OK) {
            {
                tt::UnwindLock stl(stream_lock_);
                if ((hr = gate(gen, true)) != S_OK) return hr;
                with_dmo([&](IMediaObject_ *mo) { return mo->Discontinuity(in_idx); });
            }
            hr = drain_outputs(outs, nout, gen);
            if (hr != S_OK) return hr;
        }

        LONG actual;
        { tt::AppCall app; actual = sample->GetActualDataLength(); }
        if (actual < 0) actual = 0;
        in_buf = new (std::nothrow) DmoSampleBuffer(sample, (DWORD)actual);
        if (!in_buf) return E_OUTOFMEMORY;
        refs.hold(in_buf);
        constexpr DWORD DMO_INPUT_DATA_BUFFERF_SYNCPOINT_  = 0x00000001u;
        constexpr DWORD DMO_INPUT_DATA_BUFFERF_TIME_       = 0x00000002u;
        constexpr DWORD DMO_INPUT_DATA_BUFFERF_TIMELENGTH_ = 0x00000004u;
        DWORD in_flags = 0;
        REFERENCE_TIME t0 = 0, t1 = 0, tlen = 0;
        HRESULT sphr, thr;
        {
            tt::AppCall app;
            sphr = sample->IsSyncPoint();
            thr = sample->GetTime(&t0, &t1);
        }
        if (sphr == S_OK) in_flags |= DMO_INPUT_DATA_BUFFERF_SYNCPOINT_;
        if (thr == S_OK || thr == (HRESULT)0x00040270 /* VFW_S_NO_STOP_TIME */) {
            in_flags |= DMO_INPUT_DATA_BUFFERF_TIME_ | DMO_INPUT_DATA_BUFFERF_TIMELENGTH_;
            tlen = t1 - t0;
        }

        {
            tt::UnwindLock stl(stream_lock_);
            if ((hr = gate(gen, true)) != S_OK) return hr;
            hr = with_dmo([&](IMediaObject_ *mo) {
                return mo->ProcessInput(in_idx, in_buf, in_flags, t0, tlen);
            });
        }
        refs.undo(in_buf);
        return hr >= 0 ? drain_outputs(outs, nout, gen) : hr;
    }
    HRESULT begin_flush(ds::InputPin *) override
    {
        {
            tt::ScopedLock l(lock_);
            flushing_ = true;
        }
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, nullptr);
        for (auto &s : outs) if (s.peer) s.peer->BeginFlush();
        return S_OK;
    }
    HRESULT end_flush(ds::InputPin *) override
    {
        {
            tt::UnwindLock stl(stream_lock_);
            {
                tt::ScopedLock l(lock_);   /* before the DMO's Flush, which can raise; a Receive waits for stream_lock_ */
                flushing_ = false;
                eos_ = false;
            }
            with_dmo([](IMediaObject_ *mo) { return mo->Flush(); });
        }
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, nullptr);
        for (auto &s : outs) if (s.peer) s.peer->EndFlush();
        return S_OK;
    }
    HRESULT new_segment(ds::InputPin *, REFERENCE_TIME start, REFERENCE_TIME stop, double rate) override
    {
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, nullptr);
        for (auto &s : outs) if (s.peer) s.peer->NewSegment(start, stop, rate);
        return S_OK;
    }
    HRESULT end_of_stream(ds::InputPin *pin) override
    {
        DWORD in_idx = 0, nout = 0;
        unsigned gen;
        {
            tt::ScopedLock l(lock_);
            gen = stop_gen_;
            if (HRESULT ghr = gate_locked(gen, false); ghr != S_OK) return ghr;
            if (eos_) return S_OK;
            eos_ = true;
            for (ds::BasePin *p : pins_) {
                if (p == pin) break;
                if (p->dir_ == PINDIR_INPUT) in_idx++;
            }
        }
        /* raised on the way: this end of stream has not happened */
        tt_unwind_entry not_ended(this, [](void *self) {
            DmoWrapperFilter *f = static_cast<DmoWrapperFilter *>(self);
            tt::ScopedLock l(f->lock_);
            f->eos_ = false;
        });
        tt::CallRefs refs;
        std::vector<OutPinSnap> outs = snap_outputs(refs, &nout);
        bool active = false;
        {
            tt::UnwindLock stl(stream_lock_);
            active = gate(gen, false) == S_OK;
            if (active) with_dmo([&](IMediaObject_ *mo) { return mo->Discontinuity(in_idx); });
        }
        if (active) drain_outputs(outs, nout, gen);
        {
            tt::UnwindLock stl(stream_lock_);
            active = gate(gen, false) == S_OK;
            if (active) with_dmo([](IMediaObject_ *mo) { return mo->Flush(); });
        }
        if (active) for (auto &s : outs) if (s.peer) s.peer->EndOfStream();
        return S_OK;
    }
    /* Calls fn(mo) with a live IMediaObject_ whether aggregated or non-aggregated. */
    template <class Fn>
    HRESULT with_dmo(Fn &&fn)
    {
        tt::IUnknown *iu = nullptr;
        std::shared_ptr<IMediaObject_> cur;
        {
            tt::ScopedLock l(lock_);
            iu = inner_unk_;
            cur = dmo_;
        }
        if (cur) {
            /* on the heap, or the DMO lives on when it raises */
            typedef std::shared_ptr<IMediaObject_> Ref;
            Ref *keep = new (std::nothrow) Ref(std::move(cur));
            if (!keep) return E_OUTOFMEMORY;
            HRESULT hr;
            { tt_unwind_entry u(keep, [](void *k) { if (!tt_unwind_ending) delete static_cast<Ref *>(k); }); hr = fn(keep->get()); }
            delete keep;
            return hr;
        }
        if (iu) {
            IMediaObject_ *mo = nullptr;
            HRESULT hr = iu->QueryInterface(IID_IMediaObject_, (void **)&mo);
            if (hr < 0 || !mo) return hr < 0 ? hr : E_UNEXPECTED;
            { tt_unwind_entry u(mo, [](void *m) { if (!tt_unwind_ending) static_cast<IMediaObject_ *>(m)->Release(); }); hr = fn(mo); }
            mo->Release();
            return hr;
        }
        return E_UNEXPECTED;
    }
    void destroy() override
    {
        tt::IUnknown *iu = nullptr;
        std::shared_ptr<IMediaObject_> old_dmo;
        std::shared_ptr<IWMResizerProps_> old_rp;
        {
            tt::ScopedLock l(lock_);
            iu = inner_unk_; inner_unk_ = nullptr;
            old_rp = std::move(rp_);
            old_dmo = std::move(dmo_);
        }
        old_rp.reset();
        old_dmo.reset();
        if (iu) iu->Release();
    }
    ~DmoWrapperFilter() { destroy(); pthread_mutex_destroy(&state_lock_); }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IDMOWrapperFilter_) {
            AddRef();
            *out = static_cast<IDMOWrapperFilter_ *>(&init_);
            return S_OK;
        }
        if (iid == IID_IPersistStream_) {
            AddRef();
            *out = static_cast<IPersistStream_ *>(&ps_tearoff_);
            return S_OK;
        }
        tt::IUnknown *iu = nullptr;
        std::shared_ptr<IMediaObject_> cur_dmo;
        std::shared_ptr<IWMResizerProps_> cur_rp;
        {
            tt::ScopedLock l(lock_);
            iu = inner_unk_;
            cur_dmo = dmo_;
            cur_rp = rp_;
        }
        if (iu) {
            return iu->QueryInterface(iid, out);
        }
        if (cur_dmo && iid == IID_IMediaObject_) {
            AddRef();
            *out = static_cast<IMediaObject_ *>(&mo_tearoff_);
            return S_OK;
        }
        if (cur_rp && iid == IID_IWMResizerProps_) {
            AddRef();
            *out = static_cast<IWMResizerProps_ *>(&rp_tearoff_);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI DmoWrapperMediaObjectTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DmoWrapperMediaObjectTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DmoWrapperMediaObjectTearOff::Release() { return owner_->Release(); }
std::shared_ptr<IMediaObject_> DmoWrapperMediaObjectTearOff::snap()
{
    tt::ScopedLock l(owner_->lock_);
    return owner_->dmo_;
}

HRESULT WINAPI DmoWrapperResizerPropsTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DmoWrapperResizerPropsTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DmoWrapperResizerPropsTearOff::Release() { return owner_->Release(); }
std::shared_ptr<IWMResizerProps_> DmoWrapperResizerPropsTearOff::snap()
{
    tt::ScopedLock l(owner_->lock_);
    return owner_->rp_;
}

class DmoInPin final : public ds::InputPin {
    class DmoMemInput final : public IMemInputPin_ {
        DmoInPin *pin_;
    public:
        explicit DmoMemInput(DmoInPin *p) : pin_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return pin_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return pin_->AddRef(); }
        ULONG WINAPI Release() override { return pin_->Release(); }
        HRESULT WINAPI GetAllocator(IMemAllocator_ **a) override { return pin_->mem_.GetAllocator(a); }
        HRESULT WINAPI NotifyAllocator(IMemAllocator_ *a, BOOL ro) override { return pin_->mem_.NotifyAllocator(a, ro); }
        HRESULT WINAPI GetAllocatorRequirements(ALLOCATOR_PROPERTIES *p) override { return pin_->mem_.GetAllocatorRequirements(p); }
        HRESULT WINAPI Receive(IMediaSample_ *s) override
        {
            if (!s) return E_POINTER;
            return pin_->wrapper_->receive(pin_, s);
        }
        HRESULT WINAPI ReceiveMultiple(IMediaSample_ **s, LONG n, LONG *done) override
        {
            if (!done || !tt_mem_writable(done, sizeof(*done))) return E_POINTER;
            size_t bytes = 0;
            if (!s || (n > 0 && (__builtin_mul_overflow((size_t)n, sizeof(*s), &bytes) || !tt_mem_readable(s, bytes))))
                return E_POINTER;
            HRESULT hr = S_OK;
            *done = 0;
            for (LONG i = 0; i < n && hr == S_OK; ++i) {
                hr = Receive(s[i]);
                if (hr == S_OK) (*done)++;
            }
            return hr;
        }
        HRESULT WINAPI ReceiveCanBlock() override { return pin_->mem_.ReceiveCanBlock(); }
    };
    DmoMemInput dmo_mem_{ this };
public:
    DmoWrapperFilter *wrapper_;
    DWORD stream_idx_;
    DmoInPin(DmoWrapperFilter *f, const WCHAR *name, DWORD idx) : ds::InputPin(f, name), wrapper_(f), stream_idx_(idx) {}
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IMemInputPin) { AddRef(); *out = static_cast<IMemInputPin_ *>(&dmo_mem_); return S_OK; }
        return ds::InputPin::query_extra(iid, out);
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetInputType(stream_idx_, mt, 1 /* DMO_SET_TYPEF_TEST_ONLY */); });
        return hr == S_OK ? S_OK : S_FALSE;
    }
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override
    {
        if (i < 0) return E_INVALIDARG;
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        memset(mt, 0, sizeof(*mt));
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->GetInputType(stream_idx_, (DWORD)i, mt); });
        return hr >= 0 ? S_OK : VFW_S_NO_MORE_ITEMS;
    }
    HRESULT allocator_requirements(ALLOCATOR_PROPERTIES *props) override
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        DWORD sz = 0, max_la = 0, align = 0;
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->GetInputSizeInfo(stream_idx_, &sz, &max_la, &align); });
        if (hr < 0) return E_NOTIMPL;
        props->cBuffers = 1;
        props->cbBuffer = (LONG)(sz > (DWORD)INT32_MAX ? (DWORD)INT32_MAX : sz);
        props->cbAlign = (LONG)(align > (DWORD)INT32_MAX ? (DWORD)INT32_MAX : align);
        return S_OK;
    }
    HRESULT on_connect(IPin_ *) override
    {
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetInputType(stream_idx_, &mt_, 0); });
        return hr == S_OK ? S_OK : VFW_E_TYPE_NOT_ACCEPTED;
    }
    HRESULT WINAPI Disconnect() override
    {
        HRESULT hr = ds::InputPin::Disconnect();
        if (hr == S_OK) {
            AM_MEDIA_TYPE empty{};
            wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetInputType(stream_idx_, &empty, 2 /* DMO_SET_TYPEF_CLEAR */); });
        }
        return hr;
    }
};

class DmoOutPin final : public ds::OutputPin {
public:
    DmoWrapperFilter *wrapper_;
    ds::PassThruSeeking seeking_;
    ds::PassThruPosition position_;
    DWORD stream_idx_;
    DmoOutPin(DmoWrapperFilter *f, const WCHAR *name, ds::BasePin *in_pin, DWORD idx)
        : ds::OutputPin(f, name), wrapper_(f), seeking_(this, in_pin), position_(this, &seeking_), stream_idx_(idx) {}   /* M11: the pin, not the filter */
    ~DmoOutPin() override
    {
        release_out_pin_conn(alloc_, input_);
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(stream_idx_, mt, 1 /* DMO_SET_TYPEF_TEST_ONLY */); });
        return hr == S_OK ? S_OK : S_FALSE;
    }
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override
    {
        if (i < 0) return E_INVALIDARG;
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        memset(mt, 0, sizeof(*mt));
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->GetOutputType(stream_idx_, (DWORD)i, mt); });
        return hr >= 0 ? S_OK : VFW_S_NO_MORE_ITEMS;
    }
    void buffer_props(ALLOCATOR_PROPERTIES *p) override
    {
        DWORD sz = 0, align = 0;
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->GetOutputSizeInfo(stream_idx_, &sz, &align); });
        p->cBuffers = 1;
        LONG cb = 16384;
        if (hr >= 0 && sz > 0)
            cb = (LONG)(sz > (DWORD)INT32_MAX ? (DWORD)INT32_MAX : sz);
        else if (mt_.lSampleSize > 0)
            cb = (LONG)(mt_.lSampleSize > (ULONG)INT32_MAX ? (ULONG)INT32_MAX : mt_.lSampleSize);
        if (cb < 16384) cb = 16384;
        p->cbBuffer = cb;
        p->cbAlign = (hr >= 0 && align > 0) ? (LONG)(align > (DWORD)INT32_MAX ? (DWORD)INT32_MAX : align) : 1;
        p->cbPrefix = 0;
    }
    HRESULT on_connect(IPin_ *peer) override
    {
        HRESULT hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(stream_idx_, &mt_, 0); });
        if (hr != S_OK) return VFW_E_TYPE_NOT_ACCEPTED;
        DWORD sz = 0, align = 0;
        HRESULT sz_hr = wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->GetOutputSizeInfo(stream_idx_, &sz, &align); });
        if (sz_hr < 0) {
            AM_MEDIA_TYPE empty{};
            wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(stream_idx_, &empty, 2 /* DMO_SET_TYPEF_CLEAR */); });
            return sz_hr;
        }
        hr = ds::OutputPin::on_connect(peer);
        if (hr < 0) {
            AM_MEDIA_TYPE empty{};
            wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(stream_idx_, &empty, 2 /* DMO_SET_TYPEF_CLEAR */); });
        }
        return hr;
    }
    void on_disconnect() override
    {
        /* Wait for any snap_outputs() that observed the old pointers to finish AddRef()
         * before ds::OutputPin::Disconnect() releases them outside lock_. */
        while (wrapper_->snap_inflight_ > 0)
            wrapper_->cond_wait();
    }
    HRESULT WINAPI Disconnect() override
    {
        HRESULT hr = ds::OutputPin::Disconnect();
        if (hr == S_OK) {
            AM_MEDIA_TYPE empty{};
            wrapper_->with_dmo([&](IMediaObject_ *mo) { return mo->SetOutputType(stream_idx_, &empty, 2 /* DMO_SET_TYPEF_CLEAR */); });
        }
        return hr;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IMediaSeeking && seeking_.pin_) { AddRef(); *out = &seeking_; return S_OK; }
        if (iid == IID_IMediaPosition && seeking_.pin_) { AddRef(); *out = &position_; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI DmoWrapperInitTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DmoWrapperInitTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DmoWrapperInitTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DmoWrapperInitTearOff::Init(const GUID &clsid, const GUID &category)
{
    (void)category;
    if (!tt_mem_readable(&clsid, sizeof(GUID)) || !tt_mem_readable(&category, sizeof(GUID))) return E_POINTER;
    {
        tt::ScopedLock l(owner_->lock_);
        if (owner_->dmo_ || owner_->inner_unk_) return E_UNEXPECTED;
    }
    GUID c{}, cat{};
    memcpy(&c, &clsid, sizeof(GUID));
    memcpy(&cat, &category, sizeof(GUID));

    /* Windows DMOWrapperFilter creates the DMO aggregated with its controlling IUnknown
     * and IID_IUnknown, falling back to non-aggregated creation if CLASS_E_NOAGGREGATION. */
    tt::IUnknown *inner_unk = nullptr;
    std::shared_ptr<IMediaObject_> mo;
    std::shared_ptr<IWMResizerProps_> rp;
    DWORD nin = 0, nout = 0;

    HRESULT hr = co_create_agg_via_ole32(c, owner_->controlling_unknown(), IID_IUnknown, (void **)&inner_unk);
    if (hr >= 0 && inner_unk) {
        IMediaObject_ *tmp_mo = nullptr;
        hr = inner_unk->QueryInterface(IID_IMediaObject_, (void **)&tmp_mo);
        if (hr < 0 || !tmp_mo) {
            inner_unk->Release();
            return hr < 0 ? hr : E_NOINTERFACE;
        }
        tmp_mo->GetStreamCount(&nin, &nout);
        /* Release temporary interface pointer immediately (balances outer AddRef from aggregated QI
         * while owner_ is alive; destroy() then only needs inner_unk_->Release()). */
        tmp_mo->Release();
    } else if (hr == CLASS_E_NOAGGREGATION) {
        IMediaObject_ *raw_mo = nullptr;
        hr = co_create_agg_via_ole32(c, nullptr, IID_IMediaObject_, (void **)&raw_mo);
        if (hr < 0 || !raw_mo) return hr < 0 ? hr : E_FAIL;
        mo = make_com_shared(raw_mo, false);
        IWMResizerProps_ *raw_rp = nullptr;
        if (mo->QueryInterface(IID_IWMResizerProps_, (void **)&raw_rp) >= 0 && raw_rp)
            rp = make_com_shared(raw_rp, false);
        mo->GetStreamCount(&nin, &nout);
    } else {
        return hr < 0 ? hr : E_FAIL;
    }

    if (nin > 16) nin = 16;
    if (nout > 16) nout = 16;

    bool already_init = false, oom = false;
    std::shared_ptr<IMediaObject_> dead_mo;
    std::shared_ptr<IWMResizerProps_> dead_rp;
    {
        tt::ScopedLock l(owner_->lock_);
        if (owner_->dmo_ || owner_->inner_unk_) {
            already_init = true;
        } else {
            owner_->inner_unk_ = inner_unk;
            owner_->dmo_ = std::move(mo);
            owner_->rp_ = std::move(rp);
            owner_->dmo_clsid_ = c;
            owner_->dmo_cat_ = cat;
            ds::BasePin *first_in = nullptr;
            /* "in0".."in15", "out0".."out15" (L3: i % 10 made "in10" collide with "in0") */
            auto pin_name = [](WCHAR *nm, const char *pfx, DWORD i) {
                size_t k = 0;
                while (*pfx) nm[k++] = (WCHAR)*pfx++;
                if (i >= 10) nm[k++] = (WCHAR)('0' + i / 10);
                nm[k++] = (WCHAR)('0' + i % 10);
                nm[k] = 0;
            };
            for (DWORD i = 0; i < nin && !oom; ++i) {
                WCHAR nm[16];
                pin_name(nm, "in", i);
                auto *ip = new (std::nothrow) DmoInPin(owner_, nm, i);
                if (!ip) { oom = true; break; }
                if (!first_in) first_in = ip;
                owner_->pins_.push_back(ip);
            }
            for (DWORD i = 0; i < nout && !oom; ++i) {
                WCHAR nm[16];
                pin_name(nm, "out", i);
                auto *op = new (std::nothrow) DmoOutPin(owner_, nm, first_in, i);
                if (!op) { oom = true; break; }
                owner_->pins_.push_back(op);
            }
            if (oom) {   /* M8: back to uninitialized */
                for (ds::BasePin *pp : owner_->pins_) delete pp;
                owner_->pins_.clear();
                owner_->inner_unk_ = nullptr;
                dead_mo = std::move(owner_->dmo_);
                dead_rp = std::move(owner_->rp_);
                owner_->dmo_clsid_ = GUID_NULL_;
            }
        }
    }
    if (already_init || oom) {
        if (inner_unk) inner_unk->Release();
        return oom ? E_OUTOFMEMORY : E_UNEXPECTED;
    }
    return S_OK;
}

HRESULT WINAPI DmoWrapperPersistStreamTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DmoWrapperPersistStreamTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DmoWrapperPersistStreamTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DmoWrapperPersistStreamTearOff::Load(void *pStm)
{
    ISeqStream_ds *stm = nullptr;
    HRESULT hr = seq_stream_of(pStm, &stm);
    if (hr < 0) return hr;
    GUID g[2]{};
    ULONG got = 0;
    { tt::AppCall ac; hr = stm->Read(g, sizeof(g), &got); }
    tt::com_release_safe(stm);
    if (hr < 0 || got != sizeof(g)) return hr < 0 ? hr : E_FAIL;
    if (g[0] == GUID_NULL_) return S_OK;
    return owner_->init_.Init(g[0], g[1]);
}
HRESULT WINAPI DmoWrapperPersistStreamTearOff::Save(void *pStm, BOOL)
{
    ISeqStream_ds *stm = nullptr;
    HRESULT hr = seq_stream_of(pStm, &stm);
    if (hr < 0) return hr;
    GUID g[2]{};
    {
        tt::ScopedLock l(owner_->lock_);
        g[0] = owner_->dmo_clsid_;
        g[1] = owner_->dmo_cat_;
    }
    ULONG wr = 0;
    { tt::AppCall ac; hr = stm->Write(g, sizeof(g), &wr); }
    tt::com_release_safe(stm);
    return (hr >= 0 && wr == sizeof(g)) ? S_OK : (hr < 0 ? hr : E_FAIL);
}

static bool win_file_exists(const std::u16string &path)
{
    if (path.empty()) return false;
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    auto fn = (gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW");
    if (!fn) return true;
    std::vector<WCHAR> w(path.size() + 1, 0);
    for (size_t i = 0; i < path.size(); ++i) w[i] = (WCHAR)path[i];
    return fn(w.data()) != 0xFFFFFFFFu;
}

class SourcePinSeeking final : public IMediaSeeking_ {
public:
    tt::IUnknown *outer_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;   /* M10: cur_, stop_, rate_ */
    LONGLONG cur_ = 0;
    LONGLONG stop_ = 10000000;
    double rate_ = 1.0;
    explicit SourcePinSeeking(tt::IUnknown *o) : outer_(o) {}
    ~SourcePinSeeking() { pthread_mutex_destroy(&mu_); }
    DS_DELEGATE_UNKNOWN(outer_)
    HRESULT WINAPI GetCapabilities(DWORD *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0x7Fu; return S_OK; }
    HRESULT WINAPI CheckCapabilities(DWORD *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
        DWORD want = *c;   /* L2: what is supported of what was asked */
        *c = want & 0x7Fu;
        return *c == want ? S_OK : *c ? S_FALSE : E_FAIL;
    }
    HRESULT WINAPI IsFormatSupported(const GUID *f) override { if (!f || !tt_mem_readable(f, sizeof(GUID))) return E_POINTER; return (*f == TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
    HRESULT WINAPI QueryPreferredFormat(GUID *f) override { if (!f || !tt_mem_writable(f, sizeof(GUID))) return E_POINTER; *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
    HRESULT WINAPI GetTimeFormat(GUID *f) override { return QueryPreferredFormat(f); }
    HRESULT WINAPI IsUsingTimeFormat(const GUID *f) override { return IsFormatSupported(f); }
    HRESULT WINAPI SetTimeFormat(const GUID *f) override { if (!f || !tt_mem_readable(f, sizeof(GUID))) return E_POINTER; return (*f == TIME_FORMAT_MEDIA_TIME) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetDuration(LONGLONG *d) override { return locked_poke_field(mu_, stop_, d); }
    HRESULT WINAPI GetStopPosition(LONGLONG *s) override { return locked_poke_field(mu_, stop_, s); }
    HRESULT WINAPI GetCurrentPosition(LONGLONG *c) override { return locked_poke_field(mu_, cur_, c); }
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *t, const GUID *, LONGLONG src, const GUID *) override { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; *t = src; return S_OK; }
    HRESULT WINAPI SetPositions(LONGLONG *c, DWORD cf, LONGLONG *st, DWORD sf) override
    {
        LONGLONG cv = 0, sv = 0;
        bool set_c = ((cf & 0x3u) == 1 && c && tt_mem_readable(c, sizeof(*c)) && tt_peek_copy(&cv, c, sizeof(cv)));
        bool set_s = ((sf & 0x3u) == 1 && st && tt_mem_readable(st, sizeof(*st)) && tt_peek_copy(&sv, st, sizeof(sv)));
        tt::ScopedLock l(mu_);
        if (set_c) cur_ = cv;
        if (set_s) stop_ = sv;
        return S_OK;
    }
    HRESULT WINAPI GetPositions(LONGLONG *c, LONGLONG *st) override
    {
        if ((c && !tt_mem_writable(c, sizeof(*c))) || (st && !tt_mem_writable(st, sizeof(*st)))) return E_POINTER;
        LONGLONG cv, sv;
        {
            tt::ScopedLock l(mu_);
            cv = cur_;
            sv = stop_;
        }
        if ((c && !tt_poke_copy(c, &cv, sizeof(cv))) || (st && !tt_poke_copy(st, &sv, sizeof(sv)))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAvailable(LONGLONG *e, LONGLONG *l) override
    {
        if ((e && !tt_mem_writable(e, sizeof(*e))) || (l && !tt_mem_writable(l, sizeof(*l)))) return E_POINTER;
        LONGLONG sv = tt::locked_copy(mu_, stop_);
        LONGLONG z = 0;
        if ((e && !tt_poke_copy(e, &z, sizeof(z))) || (l && !tt_poke_copy(l, &sv, sizeof(sv)))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetRate(double r) override { if (!(r > 0.0)) return E_INVALIDARG; /* L1: NaN too */ tt::ScopedLock l(mu_); rate_ = r; return S_OK; }
    HRESULT WINAPI GetRate(double *r) override { return locked_poke_field(mu_, rate_, r); }
    HRESULT WINAPI GetPreroll(LONGLONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
};

struct VIDEOINFOHEADER2_DS {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    REFERENCE_TIME AvgTimePerFrame;
    DWORD dwInterlaceFlags;
    DWORD dwCopyProtectFlags;
    DWORD dwPictAspectRatioX;
    DWORD dwPictAspectRatioY;
    DWORD dwControlFlags;
    DWORD dwReserved2;
    BITMAPINFOHEADER_ bmiHeader;
};
static_assert(sizeof(VIDEOINFOHEADER2_DS) == 112, "VIDEOINFOHEADER2 layout");

TT_GUID(IID_IServiceProvider_ds,  0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
TT_GUID(IID_IWMHeaderInfo_ds,     0x96406bda, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
TT_GUID(IID_IWMReaderAdvanced_ds, 0x96406bea, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
TT_GUID(IID_IWMReaderAdvanced2_ds,0xae14a945, 0xb90c, 0x4d0d, 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e);

struct IServiceProvider_ds : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &svc, const GUID &iid, void **out) = 0;
};

static bool asf_read_file_head(const std::u16string &path, std::vector<BYTE> &buf, size_t max_bytes)
{
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto fn_cfw = (cfw_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto fn_rf = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto fn_ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!fn_cfw || !fn_rf || !fn_ch) return false;
    std::vector<WCHAR> w(path.size() + 1, 0);
    for (size_t i = 0; i < path.size(); ++i) w[i] = (WCHAR)path[i];
    HANDLE h = fn_cfw(w.data(), 0x80000000u /* GENERIC_READ */, 7 /* FILE_SHARE_ALL */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1 || !h) return false;
    buf.assign(max_bytes, 0);
    DWORD got = 0;
    BOOL ok = fn_rf(h, buf.data(), (DWORD)max_bytes, &got, nullptr);
    fn_ch(h);
    if (!ok || got == 0) { buf.clear(); return false; }
    buf.resize(got);
    return true;
}

static void asf_parse_header_types(const std::vector<BYTE> &buf,
                                   std::vector<std::shared_ptr<AM_MEDIA_TYPE>> &vid_mts,
                                   std::vector<std::shared_ptr<AM_MEDIA_TYPE>> &aud_mts)
{
    static const GUID kAsfStreamProp = { 0xb7dc0791, 0xa9b7, 0x11cf, { 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
    static const GUID kAsfAudioMedia = { 0xf8699e40, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
    static const GUID kAsfVideoMedia = { 0xbc19efc0, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
    tt_asf_header_rates rates{};
    if (!tt_asf_parse_header_rates(buf.data(), buf.size(), &rates)) return;
    uint64_t hdr_sz = tt_rd64_le(buf.data() + 16);
    size_t hdr_end = (hdr_sz < buf.size()) ? (size_t)hdr_sz : buf.size();
    /* Pass 2: build media types from Stream Properties objects. */
    for (size_t pos = 30; pos + 24 <= hdr_end; ) {
        GUID g{};
        uint64_t osz = 0;
        memcpy(&g, buf.data() + pos, 16);
        memcpy(&osz, buf.data() + pos + 16, 8);
        if (osz < 24 || osz > hdr_end - pos) break;
        if (g == kAsfStreamProp && osz >= 78) {
            GUID stype{};
            memcpy(&stype, buf.data() + pos + 24, 16);
            DWORD tlen = 0;
            WORD flags = 0;
            memcpy(&tlen, buf.data() + pos + 64, 4);
            memcpy(&flags, buf.data() + pos + 72, 2);
            size_t tdata = pos + 78;
            if (tlen <= (pos + (size_t)osz) - tdata) {
                if (stype == kAsfAudioMedia && tlen >= 16 && tlen <= 4096) {
                    AM_MEDIA_TYPE mt{};
                    WAVEFORMATEX_DS wf{};
                    memcpy(&wf, buf.data() + tdata, tlen < sizeof(wf) ? tlen : sizeof(wf));
                    mt.majortype = MEDIATYPE_Audio;
                    mt.subtype = GUID{ (DWORD)wf.wFormatTag, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
                    mt.bFixedSizeSamples = TRUE;
                    mt.lSampleSize = wf.nBlockAlign;
                    mt.formattype = kFORMAT_WaveFormatEx;
                    mt.cbFormat = tlen;
                    mt.pbFormat = (BYTE *)buf.data() + tdata;
                    HRESULT mhr = S_OK;
                    auto sp = make_mt_shared(&mt, &mhr);
                    if (sp) aud_mts.push_back(std::move(sp));
                } else if (stype == kAsfVideoMedia && tlen >= 11 + sizeof(BITMAPINFOHEADER_) && tlen <= 4096) {
                    BITMAPINFOHEADER_ bih{};
                    memcpy(&bih, buf.data() + tdata + 11, sizeof(bih));
                    DWORD extra = tlen - 11 - (DWORD)sizeof(BITMAPINFOHEADER_);
                    DWORD br = rates.bitrates[flags & 0x7Fu];
                    GUID sub = bih.biCompression
                        ? GUID{ bih.biCompression, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } }
                        : MEDIASUBTYPE_RGB24;
                    /* Type 0: FORMAT_VideoInfo2 */
                    {
                        std::vector<BYTE> v2buf(sizeof(VIDEOINFOHEADER2_DS) + extra, 0);
                        auto *v2 = (VIDEOINFOHEADER2_DS *)v2buf.data();
                        v2->rcSource = { 0, 0, bih.biWidth, bih.biHeight };
                        v2->rcTarget = { 0, 0, bih.biWidth, bih.biHeight };
                        v2->dwBitRate = br;
                        v2->dwPictAspectRatioX = (DWORD)(bih.biWidth > 0 ? bih.biWidth : 0);
                        v2->dwPictAspectRatioY = bih.biHeight >= 0 ? (DWORD)bih.biHeight : (DWORD)(0u - (DWORD)bih.biHeight);
                        v2->bmiHeader = bih;
                        if (extra) memcpy(v2buf.data() + sizeof(VIDEOINFOHEADER2_DS), buf.data() + tdata + 11 + sizeof(bih), extra);
                        AM_MEDIA_TYPE mt{};
                        mt.majortype = MEDIATYPE_Video;
                        mt.subtype = sub;
                        mt.bTemporalCompression = TRUE;
                        mt.formattype = FORMAT_VideoInfo2;
                        mt.cbFormat = (ULONG)v2buf.size();
                        mt.pbFormat = v2buf.data();
                        HRESULT mhr = S_OK;
                        auto sp = make_mt_shared(&mt, &mhr);
                        if (sp) vid_mts.push_back(std::move(sp));
                    }
                    /* Type 1: FORMAT_VideoInfo */
                    {
                        std::vector<BYTE> v1buf(sizeof(VIDEOINFOHEADER_) + extra, 0);
                        auto *v1 = (VIDEOINFOHEADER_ *)v1buf.data();
                        v1->rcSource = { 0, 0, bih.biWidth, bih.biHeight };
                        v1->rcTarget = { 0, 0, bih.biWidth, bih.biHeight };
                        v1->dwBitRate = br;
                        v1->bmiHeader = bih;
                        if (extra) memcpy(v1buf.data() + sizeof(VIDEOINFOHEADER_), buf.data() + tdata + 11 + sizeof(bih), extra);
                        AM_MEDIA_TYPE mt{};
                        mt.majortype = MEDIATYPE_Video;
                        mt.subtype = sub;
                        mt.bTemporalCompression = TRUE;
                        mt.formattype = FORMAT_VideoInfo;
                        mt.cbFormat = (ULONG)v1buf.size();
                        mt.pbFormat = v1buf.data();
                        HRESULT mhr = S_OK;
                        auto sp = make_mt_shared(&mt, &mhr);
                        if (sp) vid_mts.push_back(std::move(sp));
                    }
                }
            }
        }
        pos += (size_t)osz;
    }
}

class AsfOutPin final : public ds::OutputPin {
public:
    SourcePinSeeking seeking_;
    GUID major_;
    std::vector<std::shared_ptr<AM_MEDIA_TYPE>> types_;
    std::shared_ptr<IMemAllocator_> alloc_ref_;
    std::shared_ptr<IMemInputPin_> input_ref_;
    AsfOutPin(ds::BaseFilter *f, const WCHAR *name, const GUID &major,
              std::vector<std::shared_ptr<AM_MEDIA_TYPE>> types = {})
        : ds::OutputPin(f, name, name), seeking_(this), major_(major), types_(std::move(types)) {}
    ~AsfOutPin() override
    {
        alloc_ref_.reset();
        input_ref_.reset();
        release_out_pin_conn(alloc_, input_);
    }
    HRESULT on_connect(IPin_ *peer) override
    {
        HRESULT hr = ds::OutputPin::on_connect(peer);
        if (hr >= 0 && alloc_ && input_) {
            std::shared_ptr<IMemAllocator_> ra = make_com_shared(alloc_);
            std::shared_ptr<IMemInputPin_> ri = make_com_shared(input_);
            std::shared_ptr<IMemAllocator_> old_a;
            std::shared_ptr<IMemInputPin_> old_i;
            {
                tt::ScopedLock l(filter_->lock_);
                old_a.swap(alloc_ref_); alloc_ref_.swap(ra);
                old_i.swap(input_ref_); input_ref_.swap(ri);
            }
            old_a.reset();
            old_i.reset();
        }
        return hr;
    }
    HRESULT WINAPI Disconnect() override
    {
        HRESULT hr = ds::OutputPin::Disconnect();
        if (hr == S_OK) {
            std::shared_ptr<IMemAllocator_> old_a;
            std::shared_ptr<IMemInputPin_> old_i;
            {
                tt::ScopedLock l(filter_->lock_);
                if (!alloc_) old_a.swap(alloc_ref_);
                if (!input_) old_i.swap(input_ref_);
            }
            old_a.reset();
            old_i.reset();
        }
        return hr;
    }
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override
    {
        if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
        if (major_ != GUID_NULL_ && mt->majortype != major_) return S_FALSE;
        return S_OK;
    }
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override
    {
        if (i < 0) return E_INVALIDARG;
        if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
        if (!types_.empty()) {
            if ((size_t)i >= types_.size()) return VFW_S_NO_MORE_ITEMS;
            return safe_mt_copy(mt, types_[(size_t)i].get());
        }
        if (i != 0 || major_ == GUID_NULL_) return VFW_S_NO_MORE_ITEMS;
        memset(mt, 0, sizeof(*mt));
        mt->majortype = major_;
        mt->bFixedSizeSamples = TRUE;
        return S_OK;
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IMediaSeeking) { AddRef(); *out = &seeking_; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

class WMAsfReaderFilter;
class WMAsfFileSource final : public IFileSourceFilter_ {
public:
    WMAsfReaderFilter *owner_;
    explicit WMAsfFileSource(WMAsfReaderFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Load(const WCHAR *file, const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI GetCurFile(WCHAR **file, AM_MEDIA_TYPE *mt) override;
};

class WMAsfServiceProvider final : public IServiceProvider_ds {
public:
    WMAsfReaderFilter *owner_;
    explicit WMAsfServiceProvider(WMAsfReaderFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI QueryService(const GUID &, const GUID &, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

class WMAsfReaderFilter final : public SafeBaseFilter {
public:
    WMAsfFileSource src_{ this };
    WMAsfServiceProvider sp_{ this };
    std::u16string file_;
    std::shared_ptr<tt::IUnknown> wm_reader_;
    std::vector<HANDLE> workers_;

    struct StreamPinTarget {
        std::shared_ptr<IMemAllocator_> alloc;
        std::shared_ptr<IMemInputPin_> input;
    };
    struct AsfWorkerCtx {
        std::vector<StreamPinTarget> targets;
    };
    static void asf_worker_proc(void *arg)
    {
        auto *ctx = (AsfWorkerCtx *)arg;
        for (auto &t : ctx->targets) {
            IMediaSample_ *s = nullptr;
            if (t.alloc->GetBuffer(&s, nullptr, nullptr, 0) >= 0 && s) {
                BYTE *ptr = nullptr;
                LONG sz = s->GetSize();
                if (s->GetPointer(&ptr) >= 0 && ptr && sz > 0) memset(ptr, 0, (size_t)sz);
                s->SetActualDataLength(sz > 0 ? (sz > 64 ? 64 : sz) : 0);
                REFERENCE_TIME t0 = 0, t1 = 400000;
                s->SetTime(&t0, &t1);
                s->SetSyncPoint(TRUE);
                LONG processed = 0;
                t.input->ReceiveMultiple(&s, 1, &processed);
                s->Release();
            }
        }
        delete ctx;
    }
    void stop_workers(bool decommit)
    {
        std::vector<HANDLE> ths;
        std::vector<std::shared_ptr<IMemAllocator_>> allocs;
        {
            tt::ScopedLock l(lock_);
            ths.swap(workers_);
            if (decommit) {
                for (ds::BasePin *p : pins_) {
                    auto *op = static_cast<AsfOutPin *>(p);
                    if (op->alloc_ref_) allocs.push_back(op->alloc_ref_);
                }
            }
        }
        for (auto &a : allocs) a->Decommit();
        for (HANDLE th : ths) if (th) ds::thread_join(th);
    }

    WMAsfReaderFilter() : SafeBaseFilter(CLSID_WMAsfReader) {}
    ~WMAsfReaderFilter() = default;
    void destroy() override
    {
        stop_workers(true);
        std::shared_ptr<tt::IUnknown> drop_r;
        { tt::ScopedLock l(lock_); drop_r.swap(wm_reader_); }
        drop_r.reset();
    }

    /* a loaded file in a graph: it must exist, and the filter gets its output pins (once). Both orders:
     * Load then JoinFilterGraph, and the usual AddFilter then Load (H4) */
    HRESULT open_file(const std::u16string &f)
    {
        if (!win_file_exists(f)) return hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
        std::vector<BYTE> head;
        std::vector<std::shared_ptr<AM_MEDIA_TYPE>> vid_mts, aud_mts;
        if (asf_read_file_head(f, head, 65536))
            asf_parse_header_types(head, vid_mts, aud_mts);
        tt::ScopedLock l(lock_);
        if (pins_.empty()) {
            auto *v = new (std::nothrow) AsfOutPin(this, DSW("Raw Video 0"), MEDIATYPE_Video, std::move(vid_mts));
            auto *a = new (std::nothrow) AsfOutPin(this, DSW("Raw Audio 1"), MEDIATYPE_Audio, std::move(aud_mts));
            if (!v || !a) { delete v; delete a; return E_OUTOFMEMORY; }   /* M8 */
            pins_.push_back(v);
            pins_.push_back(a);
        }
        return S_OK;
    }
    HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *g, const WCHAR *nm) override
    {
        if (g) {
            std::u16string f;
            { tt::ScopedLock l(lock_); f = file_; }
            if (!f.empty()) {
                HRESULT hr = open_file(f);
                if (hr < 0) return hr;
            }
        }
        return SafeBaseFilter::JoinFilterGraph(g, nm);
    }

    HRESULT WINAPI Stop() override
    {
        { tt::ScopedLock l(lock_); if (pins_.empty()) return E_FAIL; }
        stop_workers(true);
        return SafeBaseFilter::Stop();
    }
    HRESULT WINAPI Run(REFERENCE_TIME start) override
    {
        HRESULT hr = SafeBaseFilter::Run(start);
        if (hr < 0) return hr;
        stop_workers(false);
        std::vector<StreamPinTarget> targets;
        {
            tt::ScopedLock l(lock_);
            for (ds::BasePin *p : pins_) {
                auto *op = static_cast<AsfOutPin *>(p);
                if (op->alloc_ref_ && op->input_ref_)
                    targets.push_back({ op->alloc_ref_, op->input_ref_ });
            }
        }
        if (!targets.empty()) {
            bool separate = false;
            for (auto &t : targets) {
                if (t.input->ReceiveCanBlock() == S_OK) { separate = true; break; }
            }
            std::vector<HANDLE> spawned;
            if (separate) {
                for (auto &t : targets) {
                    auto *ctx = new (std::nothrow) AsfWorkerCtx{ { std::move(t) } };
                    HANDLE th = ctx ? ds::thread_start(asf_worker_proc, ctx) : nullptr;
                    if (th) spawned.push_back(th);
                    else delete ctx;
                }
            } else {
                auto *ctx = new (std::nothrow) AsfWorkerCtx{ std::move(targets) };
                HANDLE th = ctx ? ds::thread_start(asf_worker_proc, ctx) : nullptr;
                if (th) spawned.push_back(th);
                else delete ctx;
            }
            bool keep = false;
            {
                tt::ScopedLock l(lock_);
                if (state_ == State_Running && workers_.empty()) {
                    workers_.swap(spawned);
                    keep = true;
                }
            }
            if (!keep) {
                for (HANDLE th : spawned) if (th) ds::thread_join(th);
            }
        }
        return hr;
    }
    HRESULT on_stop() override  { tt::ScopedLock l(lock_); return pins_.empty() ? E_FAIL : S_OK; }
    HRESULT on_pause() override { tt::ScopedLock l(lock_); return pins_.empty() ? E_FAIL : S_OK; }
    HRESULT on_run() override   { tt::ScopedLock l(lock_); return pins_.empty() ? E_FAIL : S_OK; }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IFileSourceFilter) {
            AddRef();
            *out = static_cast<IFileSourceFilter_ *>(&src_);
            return S_OK;
        }
        if (iid == IID_IServiceProvider_ds) {
            AddRef();
            *out = static_cast<IServiceProvider_ds *>(&sp_);
            return S_OK;
        }
        if (iid == IID_IWMHeaderInfo_ds || iid == IID_IWMReaderAdvanced_ds || iid == IID_IWMReaderAdvanced2_ds) {
            std::shared_ptr<tt::IUnknown> rdr;
            { tt::ScopedLock l(lock_); rdr = wm_reader_; }
            if (!rdr) {
                typedef HRESULT (WINAPI *wmcr_t)(tt::IUnknown *, DWORD, tt::IUnknown **);
                auto fn = (wmcr_t)tt_builtin_lookup("wmvcore", "WMCreateReader");
                tt::IUnknown *raw = nullptr;
                if (fn && fn(nullptr, 0, &raw) >= 0 && raw) {
                    rdr = make_com_shared(raw, false);
                    tt::ScopedLock l(lock_);
                    if (!wm_reader_) wm_reader_ = rdr;
                    else rdr = wm_reader_;
                }
            }
            if (rdr) return rdr->QueryInterface(iid, out);
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI WMAsfServiceProvider::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WMAsfServiceProvider::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WMAsfServiceProvider::Release() { return owner_->Release(); }
HRESULT WINAPI WMAsfFileSource::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WMAsfFileSource::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WMAsfFileSource::Release() { return owner_->Release(); }
HRESULT WINAPI WMAsfFileSource::Load(const WCHAR *file, const AM_MEDIA_TYPE *mt)
{
    /* Windows WM ASF Reader ignores pmt (callers may pass uninitialized/bogus AM_MEDIA_TYPE) and rejects reload. */
    (void)mt;
    if (!file) return E_POINTER;
    std::u16string s;
    if (!safe_read_wstr(file, 4096, &s)) return E_POINTER;
    bool in_graph = false;
    {
        tt::ScopedLock l(owner_->lock_);
        if (!owner_->file_.empty()) return E_FAIL;
        owner_->file_ = s;
        in_graph = owner_->graph_ != nullptr;
    }
    HRESULT hr = in_graph ? owner_->open_file(s) : S_OK;
    if (hr < 0) { tt::ScopedLock l(owner_->lock_); owner_->file_.clear(); }   /* not loaded: a later Load may try again */
    return hr;
}
HRESULT WINAPI WMAsfFileSource::GetCurFile(WCHAR **file, AM_MEDIA_TYPE *mt)
{
    if (!file || !tt_mem_writable(file, sizeof(*file))) return E_POINTER;
    *file = nullptr;
    if (mt && !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER;
    std::u16string f;
    {
        tt::ScopedLock l(owner_->lock_);
        f = owner_->file_;
    }
    if (!f.empty()) {
        *file = co_dup_u16(f);
        if (!*file) return E_OUTOFMEMORY;
    }
    if (mt) {
        /* Windows WM ASF Reader only clears these 5 fields, leaving bFixedSizeSamples/bTemporalCompression/formattype/pbFormat untouched. */
        mt->majortype = GUID_NULL_;
        mt->subtype = GUID_NULL_;
        mt->lSampleSize = 0;
        mt->pUnk = nullptr;
        mt->cbFormat = 0;
    }
    return S_OK;
}

/* ================================================================== qdvd: DVDNavigator & DvdGraphBuilder */

class DVDNavigatorFilter;
class DvdControl2TearOff final : public IDvdControl2_ {
public:
    DVDNavigatorFilter *owner_;
    explicit DvdControl2TearOff(DVDNavigatorFilter *o) : owner_(o) {}
    static inline HRESULT clear_cmd_opt(tt::IUnknown **cmd)
    {
        if (!cmd) return S_OK;
        if (!tt_mem_writable(cmd, sizeof(*cmd))) return E_POINTER;
        *cmd = nullptr;
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI PlayTitle(ULONG, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayChapterInTitle(ULONG, ULONG, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayTimeInTitle(ULONG, DVD_HMSF_TIMECODE_ *, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI Stop() override { return S_OK; }
    HRESULT WINAPI ReturnFromSubmenu(DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayAtTime(DVD_HMSF_TIMECODE_ *, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayChapter(ULONG, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayPrevChapter(DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ReplayChapter(DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayNextChapter(DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayForwards(double, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PlayBackwards(double, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ShowMenu(DWORD, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI Resume(DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI SelectRelativeButton(DWORD) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI ActivateButton() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI SelectButton(ULONG) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI SelectAndActivateButton(ULONG) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI StillOff() override { return S_OK; }
    HRESULT WINAPI Pause(BOOL) override { return S_OK; }
    HRESULT WINAPI SelectAudioStream(ULONG, DWORD, tt::IUnknown **cmd) override { return clear_cmd_opt(cmd); }
    HRESULT WINAPI SelectSubpictureStream(ULONG, DWORD, tt::IUnknown **cmd) override { return clear_cmd_opt(cmd); }
    HRESULT WINAPI SetSubpictureState(BOOL, DWORD, tt::IUnknown **cmd) override { return clear_cmd_opt(cmd); }
    HRESULT WINAPI SelectAngle(ULONG, DWORD, tt::IUnknown **cmd) override { return clear_cmd_opt(cmd); }
    HRESULT WINAPI SelectParentalLevel(ULONG level) override;
    HRESULT WINAPI SelectParentalCountry(BYTE country[2]) override;
    HRESULT WINAPI SelectKaraokeAudioPresentationMode(ULONG) override { return S_OK; }
    HRESULT WINAPI SelectVideoModePreference(ULONG) override { return S_OK; }
    HRESULT WINAPI SetDVDDirectory(const WCHAR *path) override;
    HRESULT WINAPI ActivateAtPosition(POINT) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI SelectAtPosition(POINT) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI PlayChaptersAutoStop(ULONG, ULONG, ULONG, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI AcceptParentalLevelChange(BOOL) override { return S_OK; }
    HRESULT WINAPI SetOption(DWORD, BOOL) override { return S_OK; }
    HRESULT WINAPI SetState(tt::IUnknown *st, DWORD flags, tt::IUnknown **cmd) override;
    HRESULT WINAPI PlayPeriodInTitleAutoStop(ULONG, DVD_HMSF_TIMECODE_ *, DVD_HMSF_TIMECODE_ *, DWORD, tt::IUnknown **cmd) override { HRESULT r = clear_cmd_opt(cmd); return r < 0 ? r : VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI SetGRPM(ULONG, WORD, DWORD, tt::IUnknown **cmd) override { return clear_cmd_opt(cmd); }
    HRESULT WINAPI SelectDefaultMenuLanguage(LCID) override { return S_OK; }
    HRESULT WINAPI SelectDefaultAudioLanguage(LCID, DWORD) override { return S_OK; }
    HRESULT WINAPI SelectDefaultSubpictureLanguage(LCID, DWORD) override { return S_OK; }
};

class DvdInfo2TearOff final : public IDvdInfo2_ {
public:
    DVDNavigatorFilter *owner_;
    explicit DvdInfo2TearOff(DVDNavigatorFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCurrentDomain(DWORD *domain) override
    {
        if (!domain || !tt_mem_writable(domain, sizeof(*domain))) return E_POINTER;
        *domain = 5; /* DVD_DOMAIN_Stop */
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLocation(DVD_PLAYBACK_LOCATION2_ *loc) override
    {
        if (!loc || !tt_mem_writable(loc, sizeof(*loc))) return E_POINTER;
        memset(loc, 0, sizeof(*loc));
        return S_OK;
    }
    HRESULT WINAPI GetTotalTitleTime(DVD_HMSF_TIMECODE_ *t, ULONG *f) override
    {
        if (t) { if (!tt_mem_writable(t, sizeof(*t))) return E_POINTER; memset(t, 0, sizeof(*t)); }
        if (f) { if (!tt_mem_writable(f, sizeof(*f))) return E_POINTER; *f = 0; }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentButton(ULONG *c, ULONG *cur) override
    {
        if (!c || !cur || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        *c = 0; *cur = 0;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentAngle(ULONG *c, ULONG *cur) override
    {
        if (!c || !cur || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        *c = 1; *cur = 1;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentAudio(ULONG *c, ULONG *cur) override
    {
        if (!c || !cur || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
        *c = 0; *cur = 0;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentSubpicture(ULONG *c, ULONG *cur, BOOL *en) override
    {
        if (!c || !cur || !en || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(cur, sizeof(*cur)) || !tt_mem_writable(en, sizeof(*en))) return E_POINTER;
        *c = 0; *cur = 0; *en = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentUOPS(ULONG *uops) override
    {
        if (!uops || !tt_mem_writable(uops, sizeof(*uops))) return E_POINTER;
        *uops = 0;
        return S_OK;
    }
    HRESULT WINAPI GetAllSPRMs(void *regs) override { if (!regs || !tt_mem_writable(regs, 48)) return E_POINTER; memset(regs, 0, 48); return S_OK; }
    HRESULT WINAPI GetAllGPRMs(void *regs) override { if (!regs || !tt_mem_writable(regs, 32)) return E_POINTER; memset(regs, 0, 32); return S_OK; }
    HRESULT WINAPI GetAudioLanguage(ULONG, LCID *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0x0409; return S_OK; }
    HRESULT WINAPI GetSubpictureLanguage(ULONG, LCID *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0x0409; return S_OK; }
    HRESULT WINAPI GetTitleAttributes(ULONG, void *, void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetVMGAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetVideoAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetAudioAttributes(ULONG, void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetKaraokeAttributes(ULONG, void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetSubpictureAttributes(ULONG, void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentVolumeInfo(ULONG *vc, ULONG *cur, DWORD *side, ULONG *tc) override
    {
        if (!vc || !cur || !side || !tc || !tt_mem_writable(vc, sizeof(*vc)) || !tt_mem_writable(cur, sizeof(*cur)) ||
            !tt_mem_writable(side, sizeof(*side)) || !tt_mem_writable(tc, sizeof(*tc)))
            return E_POINTER;
        *vc = 0; *cur = 0; *side = 1; *tc = 0;
        return S_OK;
    }
    HRESULT WINAPI GetDVDTextNumberOfLanguages(ULONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI GetDVDTextLanguageInfo(ULONG, ULONG *, LCID *, DWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetDVDTextStringAsNative(ULONG, ULONG, BYTE *, ULONG, ULONG *, DWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetDVDTextStringAsUnicode(ULONG, ULONG, WCHAR *, ULONG, ULONG *, DWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetPlayerParentalLevel(ULONG *level, BYTE country_code[2]) override;
    HRESULT WINAPI GetNumberOfChapters(ULONG, ULONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI GetTitleParentalLevels(ULONG, ULONG *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI GetDVDDirectory(WCHAR *path, ULONG size, ULONG *ret_size) override;
    HRESULT WINAPI IsAudioStreamEnabled(ULONG, BOOL *en) override { if (!en || !tt_mem_writable(en, sizeof(*en))) return E_POINTER; *en = FALSE; return S_OK; }
    HRESULT WINAPI GetDiscID(const WCHAR *, ULONGLONG *id) override { if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER; *id = 0; return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetState(tt::IUnknown **st) override;
    HRESULT WINAPI GetMenuLanguages(LCID *, ULONG, ULONG *rc) override { if (!rc || !tt_mem_writable(rc, sizeof(*rc))) return E_POINTER; *rc = 0; return S_OK; }
    HRESULT WINAPI GetButtonAtPosition(POINT, ULONG *b) override { if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; *b = 0; return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI GetCmdFromEvent(LONG_PTR lParam1, tt::IUnknown **cmd) override;
    HRESULT WINAPI GetDefaultMenuLanguage(LCID *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0x0409; return S_OK; }
    HRESULT WINAPI GetDefaultAudioLanguage(LCID *l, DWORD *ext) override
    {
        if (!l || !ext || !tt_mem_writable(l, sizeof(*l)) || !tt_mem_writable(ext, sizeof(*ext))) return E_POINTER;
        *l = 0x0409; *ext = 0; return S_OK;
    }
    HRESULT WINAPI SelectDefaultSubpictureLanguage(LCID *l, DWORD *ext) override
    {
        if (!l || !ext || !tt_mem_writable(l, sizeof(*l)) || !tt_mem_writable(ext, sizeof(*ext))) return E_POINTER;
        *l = 0x0409; *ext = 0; return S_OK;
    }
    HRESULT WINAPI GetDecoderCaps(DVD_DECODER_CAPS_ *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        memset(caps, 0, sizeof(*caps));
        caps->dwSize = sizeof(*caps);
        caps->dFwdMaxRateVideo = 8.0;
        caps->dFwdMaxRateAudio = 2.0;
        caps->dFwdMaxRateSP = 8.0;
        return S_OK;
    }
    HRESULT WINAPI GetButtonRect(ULONG, RECT *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
        memset(r, 0, sizeof(*r));
        return VFW_E_DVD_NO_BUTTON_;
    }
    HRESULT WINAPI IsSubpictureStreamEnabled(ULONG, BOOL *en) override { if (!en || !tt_mem_writable(en, sizeof(*en))) return E_POINTER; *en = FALSE; return S_OK; }
};

class DvdControlTearOff final : public IDvdControl_ {
public:
    DVDNavigatorFilter *owner_;
    explicit DvdControlTearOff(DVDNavigatorFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI TitlePlay(ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ChapterPlay(ULONG, ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI TimePlay(ULONG, ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI StopForResume() override { return S_OK; }
    HRESULT WINAPI GoUp() override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI TimeSearch(ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ChapterSearch(ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI PrevPGSearch() override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI TopPGSearch() override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI NextPGSearch() override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ForwardScan(double) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI BackwardScan(double) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI MenuCall(DWORD) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI Resume() override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI UpperButtonSelect() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI LowerButtonSelect() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI LeftButtonSelect() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI RightButtonSelect() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI ButtonActivate() override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI ButtonSelectActivate(ULONG) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI StillOff() override { return S_OK; }
    HRESULT WINAPI PauseOn() override { return S_OK; }
    HRESULT WINAPI PauseOff() override { return S_OK; }
    HRESULT WINAPI MenuLanguageSelect(LCID) override { return S_OK; }
    HRESULT WINAPI AudioStreamChange(ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI SubpictureStreamChange(ULONG, BOOL) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI AngleChange(ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI ParentalLevelSelect(ULONG) override { return S_OK; }
    HRESULT WINAPI ParentalCountrySelect(WORD) override { return S_OK; }
    HRESULT WINAPI KaraokeAudioPresentationModeChange(ULONG) override { return S_OK; }
    HRESULT WINAPI VideoModePreference(ULONG) override { return S_OK; }
    HRESULT WINAPI SetRoot(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI MouseActivate(POINT) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI MouseSelect(POINT) override { return VFW_E_DVD_NO_BUTTON_; }
    HRESULT WINAPI ChapterPlayAutoStop(ULONG, ULONG, ULONG) override { return VFW_E_DVD_INVALIDDOMAIN_; }
};

class DvdInfoTearOff final : public IDvdInfo_ {
public:
    DVDNavigatorFilter *owner_;
    explicit DvdInfoTearOff(DVDNavigatorFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCurrentDomain(DWORD *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *d = 1; return S_OK; }
    HRESULT WINAPI GetCurrentLocation(void *p) override { if (!p || !tt_mem_writable(p, sizeof(ULONG) * 3)) return E_POINTER; memset(p, 0, sizeof(ULONG) * 3); return S_OK; }
    HRESULT WINAPI GetTotalTitleTime(ULONG *t) override { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; *t = 0; return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentButton(ULONG *a, ULONG *b) override { if (!a || !b || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; *a = 0; *b = 0; return S_OK; }
    HRESULT WINAPI GetCurrentAngle(ULONG *a, ULONG *b) override { if (!a || !b || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; *a = 1; *b = 1; return S_OK; }
    HRESULT WINAPI GetCurrentAudio(ULONG *a, ULONG *b) override { if (!a || !b || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; *a = 0; *b = 0; return S_OK; }
    HRESULT WINAPI GetCurrentSubpicture(ULONG *a, ULONG *b, BOOL *c) override { if (!a || !b || !c || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b)) || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *a = 0; *b = 0; *c = FALSE; return S_OK; }
    HRESULT WINAPI GetCurrentUOPS(ULONG *u) override { if (!u || !tt_mem_writable(u, sizeof(*u))) return E_POINTER; *u = 0; return S_OK; }
    HRESULT WINAPI GetAllSPRMs(void *p) override { if (!p || !tt_mem_writable(p, 48)) return E_POINTER; memset(p, 0, 48); return S_OK; }
    HRESULT WINAPI GetAllGPRMs(void *p) override { if (!p || !tt_mem_writable(p, 32)) return E_POINTER; memset(p, 0, 32); return S_OK; }
    HRESULT WINAPI GetAudioLanguage(ULONG, LCID *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0x0409; return S_OK; }
    HRESULT WINAPI GetSubpictureLanguage(ULONG, LCID *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0x0409; return S_OK; }
    HRESULT WINAPI GetTitleAttributes(ULONG, void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetVMGAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentVideoAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentAudioAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentSubpictureAttributes(void *) override { return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetCurrentVolumeInfo(ULONG *a, ULONG *b, DWORD *c, ULONG *d) override { if (!a || !b || !c || !d || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b)) || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *a = 0; *b = 0; *c = 1; *d = 0; return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetDVDTextInfo(BYTE *, ULONG, ULONG *r) override { if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER; *r = 0; return VFW_E_DVD_INVALIDDOMAIN_; }
    HRESULT WINAPI GetPlayerParentalLevel(ULONG *l, ULONG *c) override { if (!l || !c || !tt_mem_writable(l, sizeof(*l)) || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *l = 8; *c = 0x5553; return S_OK; }
    HRESULT WINAPI GetNumberOfChapters(ULONG, ULONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI GetTitleParentalLevels(ULONG, ULONG *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI GetRoot(char *p, ULONG sz, ULONG *r) override { if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER; if (p && sz && tt_mem_writable(p, 1)) p[0] = 0; *r = 0; return S_OK; }
};

class DvdPagesTearOff final : public ISpecifyPropertyPages_ {
public:
    DVDNavigatorFilter *owner_;
    explicit DvdPagesTearOff(DVDNavigatorFilter *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPages(void *pPages) override
    {
        struct CAUUID_ { ULONG cElems; GUID *pElems; };
        if (!pPages || !tt_mem_writable(pPages, sizeof(CAUUID_))) return E_POINTER;
        memset(pPages, 0, sizeof(CAUUID_));
        return S_OK;
    }
};

class DVDNavigatorFilter final : public SafeBaseFilter {
public:
    DvdControlTearOff ctrl1_{ this };
    DvdInfoTearOff info1_{ this };
    DvdControl2TearOff ctrl_{ this };
    DvdInfo2TearOff info_{ this };
    DvdPagesTearOff pages_{ this };
    std::u16string dvd_dir_;
    ULONG parental_level_ = 8;
    BYTE country_[2] = { 'U', 'S' };

    DVDNavigatorFilter() : SafeBaseFilter(CLSID_DVDNavigator)
    {
        if (auto *p = new (std::nothrow) GenericOutPin(this, DSW("Video"), nullptr, MEDIATYPE_Video, GUID_NULL_)) pins_.push_back(p);
        if (auto *p = new (std::nothrow) GenericOutPin(this, DSW("AC3"), nullptr, MEDIATYPE_Audio, GUID_NULL_)) pins_.push_back(p);
        if (auto *p = new (std::nothrow) GenericOutPin(this, DSW("SubPicture"), nullptr, MEDIATYPE_Video, GUID_NULL_)) pins_.push_back(p);
    }
    bool pins_ok() const { return pins_.size() == 3; }

    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IDvdControl_)          { AddRef(); *out = static_cast<IDvdControl_ *>(&ctrl1_); return S_OK; }
        if (iid == IID_IDvdInfo_)             { AddRef(); *out = static_cast<IDvdInfo_ *>(&info1_); return S_OK; }
        if (iid == IID_IDvdControl2_)         { AddRef(); *out = static_cast<IDvdControl2_ *>(&ctrl_); return S_OK; }
        if (iid == IID_IDvdInfo2_)            { AddRef(); *out = static_cast<IDvdInfo2_ *>(&info_); return S_OK; }
        if (iid == IID_ISpecifyPropertyPages_){ AddRef(); *out = static_cast<ISpecifyPropertyPages_ *>(&pages_); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};

HRESULT WINAPI DvdControlTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DvdControlTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DvdControlTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DvdInfoTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DvdInfoTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DvdInfoTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DvdPagesTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DvdPagesTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DvdPagesTearOff::Release() { return owner_->Release(); }

HRESULT WINAPI DvdControl2TearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DvdControl2TearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DvdControl2TearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DvdControl2TearOff::SelectParentalLevel(ULONG level)
{
    if (level < 1 || level > 8) return E_INVALIDARG;
    tt::ScopedLock l(owner_->lock_);
    owner_->parental_level_ = level;
    return S_OK;
}
HRESULT WINAPI DvdControl2TearOff::SelectParentalCountry(BYTE country[2])
{
    BYTE cc[2]{};
    if (!country || !tt_mem_readable(country, 2) || !tt_peek_copy(cc, country, 2)) return E_POINTER;
    tt::ScopedLock l(owner_->lock_);
    owner_->country_[0] = cc[0];
    owner_->country_[1] = cc[1];
    return S_OK;
}
HRESULT WINAPI DvdControl2TearOff::SetDVDDirectory(const WCHAR *path)
{
    std::u16string s;
    if (path && !safe_read_wstr(path, 4096, &s)) return E_POINTER;
    tt::ScopedLock l(owner_->lock_);
    owner_->dvd_dir_ = std::move(s);
    return S_OK;
}

HRESULT WINAPI DvdInfo2TearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI DvdInfo2TearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI DvdInfo2TearOff::Release() { return owner_->Release(); }
HRESULT WINAPI DvdInfo2TearOff::GetPlayerParentalLevel(ULONG *level, BYTE country_code[2])
{
    if (level && !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
    if (country_code && !tt_mem_writable(country_code, 2)) return E_POINTER;
    ULONG lvl;
    BYTE cc[2];
    {
        tt::ScopedLock l(owner_->lock_);
        lvl = owner_->parental_level_;
        cc[0] = owner_->country_[0];
        cc[1] = owner_->country_[1];
    }
    if ((level && !tt_poke(level, lvl)) || (country_code && !tt_poke_copy(country_code, cc, 2))) return E_POINTER;
    return S_OK;
}
struct IDvdState_ds : tt::IUnknown {
    virtual HRESULT WINAPI GetDiscID(ULONGLONG *pullUniqueID) = 0;
    virtual HRESULT WINAPI GetParentalLevel(ULONG *pulParentalLevel) = 0;
};
TT_GUID(IID_IDvdState_ds, 0x86303d6d, 0x1c4a, 0x4087, 0xab, 0x42, 0xf7, 0x11, 0x16, 0x70, 0x48, 0xef);
TT_GUID(IID_IDvdCmd_ds,   0x5a4a97e4, 0x94ee, 0x4a55, 0x97, 0x51, 0x74, 0xb5, 0x64, 0x3a, 0xa2, 0x7d);

class DvdStateImpl final : public tt::Com<DvdStateImpl, IDvdState_ds> {
    ULONGLONG disc_id_;
    ULONG parental_;
public:
    DvdStateImpl(ULONGLONG id, ULONG parental) : disc_id_(id), parental_(parental) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDvdState_ds) { AddRef(); *out = static_cast<IDvdState_ds *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetDiscID(ULONGLONG *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        *id = disc_id_;
        return S_OK;
    }
    HRESULT WINAPI GetParentalLevel(ULONG *lvl) override
    {
        if (!lvl || !tt_mem_writable(lvl, sizeof(*lvl))) return E_POINTER;
        *lvl = parental_;
        return S_OK;
    }
};

HRESULT WINAPI DvdControl2TearOff::SetState(tt::IUnknown *st, DWORD, tt::IUnknown **cmd)
{
    HRESULT r = clear_cmd_opt(cmd);
    if (r < 0) return r;
    if (!st || !tt_probe_com_iface(st, 3, true)) return E_POINTER;
    IDvdState_ds *ds = nullptr;
    HRESULT hr = E_NOINTERFACE;
    { tt::AppCall ac; hr = st->QueryInterface(IID_IDvdState_ds, (void **)&ds); }
    if (hr < 0 || !ds) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(ds, 5, true)) { tt::com_release_safe(ds); return E_FAIL; }
    ULONG lvl = 0;
    { tt::AppCall ac; hr = ds->GetParentalLevel(&lvl); }
    tt::com_release_safe(ds);
    if (hr >= 0 && lvl >= 1 && lvl <= 8) {
        tt::ScopedLock l(owner_->lock_);
        owner_->parental_level_ = lvl;
    }
    return S_OK;
}
HRESULT WINAPI DvdInfo2TearOff::GetState(tt::IUnknown **st)
{
    if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
    *st = nullptr;
    ULONG lvl = 8;
    { tt::ScopedLock l(owner_->lock_); lvl = owner_->parental_level_; }
    auto *obj = new (std::nothrow) DvdStateImpl(0, lvl);
    if (!obj) return E_OUTOFMEMORY;
    *st = obj;
    return S_OK;
}
HRESULT WINAPI DvdInfo2TearOff::GetCmdFromEvent(LONG_PTR lParam1, tt::IUnknown **cmd)
{
    if (!cmd || !tt_mem_writable(cmd, sizeof(*cmd))) return E_POINTER;
    *cmd = nullptr;
    if (!lParam1) return E_INVALIDARG;
    auto *u = reinterpret_cast<tt::IUnknown *>(lParam1);
    if (!tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
    HRESULT hr = E_NOINTERFACE;
    { tt::AppCall ac; hr = u->QueryInterface(IID_IDvdCmd_ds, (void **)cmd); }
    return hr;
}
HRESULT WINAPI DvdInfo2TearOff::GetDVDDirectory(WCHAR *path, ULONG size, ULONG *ret_size)
{
    if (!ret_size || !tt_mem_writable(ret_size, sizeof(*ret_size))) return E_POINTER;
    std::u16string dir;
    { tt::ScopedLock l(owner_->lock_); dir = owner_->dvd_dir_; }
    ULONG need = (ULONG)(dir.size() + 1);
    if (!tt_poke(ret_size, need)) return E_POINTER;
    if (!path || size == 0) return S_OK;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)size, sizeof(WCHAR), &bytes) || !tt_mem_writable(path, bytes)) return E_POINTER;
    ULONG copy = std::min<ULONG>(size - 1, (ULONG)dir.size());
    WCHAR nul = 0;
    if ((copy > 0 && !tt_poke_copy(path, dir.data(), copy * sizeof(WCHAR))) ||
        !tt_poke_copy(path + copy, &nul, sizeof(WCHAR)))
        return E_POINTER;
    return size >= need ? S_OK : S_FALSE;
}

class DvdGraphBuilderImpl final : public tt::AggCom<DvdGraphBuilderImpl, IDvdGraphBuilder_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<IGraphBuilder_> graph_;
    std::shared_ptr<IBaseFilter_> nav_;

    ~DvdGraphBuilderImpl()
    {
        nav_.reset();
        graph_.reset();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT ensure_graph_and_nav(std::shared_ptr<IGraphBuilder_> *out_g, std::shared_ptr<IBaseFilter_> *out_n)
    {
        std::shared_ptr<IGraphBuilder_> cur_g;
        std::shared_ptr<IBaseFilter_> cur_n;
        pthread_mutex_lock(&lock_);
        cur_g = graph_;
        cur_n = nav_;
        pthread_mutex_unlock(&lock_);
        if (!cur_g) {
            IGraphBuilder_ *raw_g = nullptr;
            HRESULT hr = co_create_helper(CLSID_FilterGraph, IID_IGraphBuilder, (void **)&raw_g);
            if (hr < 0) return hr;
            std::shared_ptr<IGraphBuilder_> g = make_com_shared(raw_g, false);
            IBaseFilter_ *raw_n = nullptr;
            hr = co_create_helper(CLSID_DVDNavigator, IID_IBaseFilter, (void **)&raw_n);
            if (hr < 0) return hr;
            std::shared_ptr<IBaseFilter_> n = make_com_shared(raw_n, false);
            g->AddFilter(n.get(), DSW("DVD Navigator"));
            pthread_mutex_lock(&lock_);
            if (!graph_) {
                graph_ = g;
                nav_ = n;
            }
            cur_g = graph_;
            cur_n = nav_;
            pthread_mutex_unlock(&lock_);
        }
        if (out_g) *out_g = std::move(cur_g);
        if (out_n) *out_n = std::move(cur_n);
        return S_OK;
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IDvdGraphBuilder_) {
            AddRef();
            *out = static_cast<IDvdGraphBuilder_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetFiltergraph(IGraphBuilder_ **graph) override
    {
        if (!graph || !tt_mem_writable(graph, sizeof(*graph))) return E_POINTER;
        *graph = nullptr;
        std::shared_ptr<IGraphBuilder_> g;
        HRESULT hr = ensure_graph_and_nav(&g, nullptr);
        if (hr < 0) return hr;
        *graph = g.get();
        if (g) g->AddRef();
        return S_OK;
    }

    HRESULT WINAPI GetDvdInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        std::shared_ptr<IGraphBuilder_> fg;
        std::shared_ptr<IBaseFilter_> nav;
        HRESULT hr = ensure_graph_and_nav(&fg, &nav);
        if (hr < 0) return hr;
        hr = nav->QueryInterface(g, out);
        if (hr < 0) hr = fg->QueryInterface(g, out);
        return hr;
    }

    HRESULT WINAPI RenderDvdVideoVolume(const WCHAR *path, DWORD, AM_DVD_RENDERSTATUS_ *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        memset(status, 0, sizeof(*status));
        std::shared_ptr<IGraphBuilder_> fg;
        std::shared_ptr<IBaseFilter_> nav;
        HRESULT hr = ensure_graph_and_nav(&fg, &nav);
        if (hr < 0) return hr;
        if (path) {
            std::u16string p;
            if (!safe_read_wstr(path, 4096, &p)) return E_POINTER;
            IDvdControl2_ *ctrl = nullptr;
            if (nav->QueryInterface(IID_IDvdControl2_, (void **)&ctrl) >= 0 && ctrl) {
                ctrl->SetDVDDirectory((const WCHAR *)p.c_str());
                ctrl->Release();
            }
        }
        status->bDvdVolInvalid = TRUE;
        return VFW_E_DVD_RENDERFAIL_;
    }
};

/* ================================================================== qedit: AMTimeline & MediaDet */

class AMTimelineObjImpl;
class AMTimelineGroupTearOff final : public IAMTimelineGroup_ {
public:
    AMTimelineObjImpl *owner_;
    explicit AMTimelineGroupTearOff(AMTimelineObjImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetTimeline(IAMTimeline_ *timeline) override;
    HRESULT WINAPI GetTimeline(IAMTimeline_ **timeline) override;
    HRESULT WINAPI GetPriority(LONG *priority) override;
    HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE *a) override;
    HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *a) override;
    HRESULT WINAPI SetOutputFPS(double fps) override;
    HRESULT WINAPI GetOutputFPS(double *fps) override;
    HRESULT WINAPI SetGroupName(BSTR name) override;
    HRESULT WINAPI GetGroupName(BSTR *name) override;
    HRESULT WINAPI SetPreviewMode(BOOL preview) override;
    HRESULT WINAPI GetPreviewMode(BOOL *preview) override;
    HRESULT WINAPI SetMediaTypeForVB(LONG type) override;
    HRESULT WINAPI GetOutputBuffering(int *buffer) override;
    HRESULT WINAPI SetOutputBuffering(int buffer) override;
    HRESULT WINAPI SetSmartRecompressFormat(LONG *format) override;
    HRESULT WINAPI GetSmartRecompressFormat(LONG **format) override;
    HRESULT WINAPI IsSmartRecompressFormatSet(BOOL *set) override;
    HRESULT WINAPI IsRecompressFormatDirty(BOOL *dirty) override;
    HRESULT WINAPI ClearRecompressFormatDirty() override;
    HRESULT WINAPI SetRecompFormatFromSource(tt::IUnknown *src) override;
};

struct SCompFmt0_ds {
    LONG nFormatId;
    AM_MEDIA_TYPE MediaType;
};

struct TimelineMtBox {
    LONG refs = 1;
    AM_MEDIA_TYPE mt = {};
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            safe_mt_free(&mt);
            delete this;
        }
    }
};

class AMTimelineObjImpl final : public tt::Com<AMTimelineObjImpl, IAMTimelineObj_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD type_;
    REFERENCE_TIME start_ = 0, stop_ = 0;
    GUID sub_clsid_ = GUID_NULL_;
    LONG user_id_ = 0;
    std::u16string user_name_;
    BOOL muted_ = FALSE, locked_ = FALSE;
    void *timeline_ = nullptr;
    AMTimelineGroupTearOff group_to_{ this };
    double output_fps_ = 15.0;
    std::u16string group_name_;
    BOOL preview_mode_ = TRUE;
    int output_buffering_ = 30;
    TimelineMtBox *group_mt_ = nullptr;
    TimelineMtBox *smart_recomp_mt_ = nullptr;
    bool smart_recomp_dirty_ = false;

    AMTimelineObjImpl(DWORD t, void *tl) : type_(t), timeline_(tl) {}
    ~AMTimelineObjImpl()
    {
        if (group_mt_) group_mt_->unpin();
        if (smart_recomp_mt_) smart_recomp_mt_->unpin();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAMTimelineObj_) {
            AddRef();
            *out = static_cast<IAMTimelineObj_ *>(this);
            return S_OK;
        }
        if (type_ == 128 /* TIMELINE_MAJOR_TYPE_GROUP */ && g == IID_IAMTimelineGroup_) {
            AddRef();
            *out = static_cast<IAMTimelineGroup_ *>(&group_to_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetStartStop(REFERENCE_TIME *st, REFERENCE_TIME *sp) override
    {
        if (!st || !sp || !tt_mem_writable(st, sizeof(*st)) || !tt_mem_writable(sp, sizeof(*sp))) return E_POINTER;
        REFERENCE_TIME a, b;
        { tt::ScopedLock l(lock_); a = start_; b = stop_; }
        if (!tt_poke_copy(st, &a, sizeof(a)) || !tt_poke_copy(sp, &b, sizeof(b))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStartStop2(double *st, double *sp) override
    {
        if (!st || !sp || !tt_mem_writable(st, sizeof(*st)) || !tt_mem_writable(sp, sizeof(*sp))) return E_POINTER;
        REFERENCE_TIME a, b;
        { tt::ScopedLock l(lock_); a = start_; b = stop_; }
        double da = (double)a / 1e7, db = (double)b / 1e7;
        if (!tt_poke_copy(st, &da, sizeof(da)) || !tt_poke_copy(sp, &db, sizeof(db))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI FixTimes(REFERENCE_TIME *st, REFERENCE_TIME *sp) override
    {
        if (!st || !sp || !tt_mem_writable(st, sizeof(*st)) || !tt_mem_writable(sp, sizeof(*sp))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI FixTimes2(double *st, double *sp) override
    {
        if (!st || !sp || !tt_mem_writable(st, sizeof(*st)) || !tt_mem_writable(sp, sizeof(*sp))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetStartStop(REFERENCE_TIME st, REFERENCE_TIME sp) override
    {
        if (sp < st) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        start_ = st; stop_ = sp;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetStartStop2(double st, double sp) override
    {
        REFERENCE_TIME rst = 0, rsp = 0;
        if (!safe_double_to_reftime(st, &rst) || !safe_double_to_reftime(sp, &rsp) || rsp < rst) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        start_ = rst; stop_ = rsp;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetPropertySetter(tt::IUnknown **s) override { if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER; *s = nullptr; return S_FALSE; }
    HRESULT WINAPI SetPropertySetter(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetSubObject(tt::IUnknown **o) override { if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER; *o = nullptr; return S_FALSE; }
    HRESULT WINAPI SetSubObject(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI SetSubObjectGUID(GUID g) override { pthread_mutex_lock(&lock_); sub_clsid_ = g; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI SetSubObjectGUIDB(BSTR) override { return S_OK; }
    HRESULT WINAPI GetSubObjectGUID(GUID *g) override
    {
        return locked_poke_field(lock_, sub_clsid_, g);
    }
    HRESULT WINAPI GetSubObjectGUIDB(BSTR *b) override
    {
        if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        GUID g = sub_clsid_;
        pthread_mutex_unlock(&lock_);
        *b = alloc_bstr_u16(guid_to_u16(g));
        return *b ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetSubObjectLoaded(BOOL *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = FALSE; return S_OK; }
    HRESULT WINAPI GetTimelineType(DWORD *t) override
    {
        return locked_poke_field(lock_, type_, t);
    }
    HRESULT WINAPI SetTimelineType(DWORD t) override
    {
        pthread_mutex_lock(&lock_);
        bool same = (t == type_);
        pthread_mutex_unlock(&lock_);
        return same ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetUserID(LONG *id) override
    {
        return locked_poke_field(lock_, user_id_, id);
    }
    HRESULT WINAPI SetUserID(LONG id) override { pthread_mutex_lock(&lock_); user_id_ = id; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI GetGenID(GUID *g) override { if (!g || !tt_mem_writable(g, sizeof(GUID))) return E_POINTER; *g = GUID_NULL_; return S_OK; }
    HRESULT WINAPI GetUserName(BSTR *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string nm = user_name_;
        pthread_mutex_unlock(&lock_);
        *n = alloc_bstr_u16(nm);
        return *n ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI SetUserName(BSTR n) override
    {
        std::u16string nm;
        if (n && !safe_read_wstr(n, 1024, &nm)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        user_name_ = std::move(nm);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetUserData(BYTE *, LONG *sz) override { if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_POINTER; *sz = 0; return S_OK; }
    HRESULT WINAPI SetUserData(BYTE *, LONG) override { return S_OK; }
    HRESULT WINAPI GetMuted(BOOL *m) override
    {
        return locked_poke_field(lock_, muted_, m);
    }
    HRESULT WINAPI SetMuted(BOOL m) override { pthread_mutex_lock(&lock_); muted_ = m ? TRUE : FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI GetLocked(BOOL *l) override
    {
        return locked_poke_field(lock_, locked_, l);
    }
    HRESULT WINAPI SetLocked(BOOL l) override { pthread_mutex_lock(&lock_); locked_ = l ? TRUE : FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI GetDirtyRange(REFERENCE_TIME *a, REFERENCE_TIME *b) override
    {
        if (a && !tt_mem_writable(a, sizeof(*a))) return E_POINTER;
        if (b && !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
        if (a) *a = 0;
        if (b) *b = 0;
        return S_OK;
    }
    HRESULT WINAPI GetDirtyRange2(double *a, double *b) override
    {
        if (a && !tt_mem_writable(a, sizeof(*a))) return E_POINTER;
        if (b && !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
        if (a) *a = 0.0;
        if (b) *b = 0.0;
        return S_OK;
    }
    HRESULT WINAPI SetDirtyRange(REFERENCE_TIME, REFERENCE_TIME) override { return S_OK; }
    HRESULT WINAPI SetDirtyRange2(double, double) override { return S_OK; }
    HRESULT WINAPI ClearDirty() override { return S_OK; }
    HRESULT WINAPI Remove() override { return S_OK; }
    HRESULT WINAPI RemoveAll() override { return S_OK; }
    HRESULT WINAPI GetTimelineNoRef(void **tl) override
    {
        if (!tl || !tt_mem_writable(tl, sizeof(*tl))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        void *p = timeline_;
        pthread_mutex_unlock(&lock_);
        *tl = p;
        return p ? S_OK : E_NOINTERFACE;
    }
    HRESULT WINAPI GetGroupIBelongTo(void **gr) override
    {
        if (!gr || !tt_mem_writable(gr, sizeof(*gr))) return E_POINTER;
        *gr = nullptr;
        if (type_ == 128 /* TIMELINE_MAJOR_TYPE_GROUP */) return QueryInterface(IID_IAMTimelineGroup_, gr);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetEmbedDepth(LONG *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *d = 0; return S_OK; }
};

HRESULT WINAPI AMTimelineGroupTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AMTimelineGroupTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AMTimelineGroupTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AMTimelineGroupTearOff::SetTimeline(IAMTimeline_ *tl)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->timeline_ = tl;
    pthread_mutex_unlock(&owner_->lock_);
    ds::weak_drain(&owner_->timeline_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetTimeline(IAMTimeline_ **tl)
{
    if (!tl || !tt_mem_writable(tl, sizeof(*tl))) return E_POINTER;
    *tl = nullptr;
    tt::UnwindUndo u(nullptr, ds::weak_pin_undo, true);
    IAMTimeline_ *t = nullptr;
    ds::WeakStripe *st = nullptr;
    {
        tt::ScopedLock l(owner_->lock_);
        t = static_cast<IAMTimeline_ *>(owner_->timeline_);
        if (t) st = ds::weak_pin_enter(&owner_->timeline_, u);
    }
    if (t && !st) return E_OUTOFMEMORY;
    if (t) {
        { tt::AppCall app; t->AddRef(); }
        ds::weak_pin_leave(st, u);
    }
    *tl = t;
    return t ? S_OK : E_NOINTERFACE;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetPriority(LONG *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    *p = 0;
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetMediaType(AM_MEDIA_TYPE *a)
{
    if (!a || !tt_mem_writable(a, sizeof(*a))) return E_POINTER;
    TimelineMtBox *b = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    b = owner_->group_mt_;
    if (b) b->pin();
    pthread_mutex_unlock(&owner_->lock_);
    if (!b) { memset(a, 0, sizeof(*a)); return S_OK; }
    HRESULT hr = safe_mt_copy(a, &b->mt);
    b->unpin();
    return hr;
}
HRESULT WINAPI AMTimelineGroupTearOff::SetMediaType(AM_MEDIA_TYPE *a)
{
    if (!a || !tt_mem_readable(a, sizeof(*a))) return E_POINTER;
    auto *nb = new (std::nothrow) TimelineMtBox();
    if (!nb) return E_OUTOFMEMORY;
    HRESULT hr = safe_mt_copy(&nb->mt, a);
    if (hr < 0) { delete nb; return hr; }
    TimelineMtBox *old = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    old = owner_->group_mt_;
    owner_->group_mt_ = nb;
    pthread_mutex_unlock(&owner_->lock_);
    if (old) old->unpin();
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::SetOutputFPS(double fps)
{
    if (!std::isfinite(fps) || fps <= 0.0) return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    owner_->output_fps_ = fps;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetOutputFPS(double *fps)
{
    return locked_poke_field(owner_->lock_, owner_->output_fps_, fps);
}
HRESULT WINAPI AMTimelineGroupTearOff::SetGroupName(BSTR name)
{
    std::u16string s;
    if (name && !safe_read_wstr(name, 4096, &s)) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    owner_->group_name_ = std::move(s);
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetGroupName(BSTR *name)
{
    if (!name || !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    std::u16string s = owner_->group_name_;
    pthread_mutex_unlock(&owner_->lock_);
    *name = tt_SysAllocStringLen((const WCHAR *)s.c_str(), (UINT)s.size());
    return *name ? S_OK : E_OUTOFMEMORY;
}
HRESULT WINAPI AMTimelineGroupTearOff::SetPreviewMode(BOOL preview)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->preview_mode_ = preview ? TRUE : FALSE;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetPreviewMode(BOOL *preview)
{
    return locked_poke_field(owner_->lock_, owner_->preview_mode_, preview);
}
HRESULT WINAPI AMTimelineGroupTearOff::SetMediaTypeForVB(LONG type)
{
    if (type != 0 && type != 1) return E_INVALIDARG;
    auto *nb = new (std::nothrow) TimelineMtBox();
    if (!nb) return E_OUTOFMEMORY;
    nb->mt.majortype = (type == 0) ? MEDIATYPE_Video : MEDIATYPE_Audio;
    TimelineMtBox *old = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    old = owner_->group_mt_;
    owner_->group_mt_ = nb;
    pthread_mutex_unlock(&owner_->lock_);
    if (old) old->unpin();
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetOutputBuffering(int *buf)
{
    return locked_poke_field(owner_->lock_, owner_->output_buffering_, buf);
}
HRESULT WINAPI AMTimelineGroupTearOff::SetOutputBuffering(int buf)
{
    if (buf < 0) return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    owner_->output_buffering_ = buf;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::SetSmartRecompressFormat(LONG *fmt)
{
    if (!fmt) {
        TimelineMtBox *old = nullptr;
        pthread_mutex_lock(&owner_->lock_);
        old = owner_->smart_recomp_mt_;
        owner_->smart_recomp_mt_ = nullptr;
        owner_->smart_recomp_dirty_ = false;
        pthread_mutex_unlock(&owner_->lock_);
        if (old) old->unpin();
        return S_OK;
    }
    if (!tt_mem_readable(fmt, sizeof(SCompFmt0_ds))) return E_POINTER;
    SCompFmt0_ds in{};
    memcpy(&in, fmt, sizeof(in));
    if (in.nFormatId != 0) return E_INVALIDARG;
    auto *nb = new (std::nothrow) TimelineMtBox();
    if (!nb) return E_OUTOFMEMORY;
    HRESULT hr = safe_mt_copy(&nb->mt, &in.MediaType);
    if (hr < 0) { delete nb; return hr; }
    TimelineMtBox *old = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    old = owner_->smart_recomp_mt_;
    owner_->smart_recomp_mt_ = nb;
    owner_->smart_recomp_dirty_ = true;
    pthread_mutex_unlock(&owner_->lock_);
    if (old) old->unpin();
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::GetSmartRecompressFormat(LONG **f)
{
    if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
    *f = nullptr;
    TimelineMtBox *b = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    b = owner_->smart_recomp_mt_;
    if (b) b->pin();
    pthread_mutex_unlock(&owner_->lock_);
    if (!b) return S_OK;
    auto *out = (SCompFmt0_ds *)co_zalloc(sizeof(SCompFmt0_ds));
    if (!out) { b->unpin(); return E_OUTOFMEMORY; }
    out->nFormatId = 0;
    HRESULT hr = safe_mt_copy(&out->MediaType, &b->mt);
    b->unpin();
    if (hr < 0) { tt_CoTaskMemFree(out); return hr; }
    *f = &out->nFormatId;
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::IsSmartRecompressFormatSet(BOOL *s)
{
    if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
    BOOL v;
    { tt::ScopedLock l(owner_->lock_); v = owner_->smart_recomp_mt_ ? TRUE : FALSE; }
    return tt_poke(s, v) ? S_OK : E_POINTER;
}
HRESULT WINAPI AMTimelineGroupTearOff::IsRecompressFormatDirty(BOOL *d)
{
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
    BOOL v;
    { tt::ScopedLock l(owner_->lock_); v = owner_->smart_recomp_dirty_ ? TRUE : FALSE; }
    return tt_poke(d, v) ? S_OK : E_POINTER;
}
HRESULT WINAPI AMTimelineGroupTearOff::ClearRecompressFormatDirty()
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->smart_recomp_dirty_ = false;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI AMTimelineGroupTearOff::SetRecompFormatFromSource(tt::IUnknown *src)
{
    if (!src || !tt_probe_com_iface(src, 3, true)) return E_POINTER;
    return S_OK;
}

class AMTimelineImpl final : public tt::AggCom<AMTimelineImpl, IAMTimeline_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<IAMTimelineObj_>> groups_;
    LONG insert_mode_ = 1;
    BOOL transitions_ = TRUE, effects_ = TRUE;
    double fps_ = 15.0;
    GUID def_trans_ = GUID_NULL_, def_eff_ = GUID_NULL_;

    static void detach_group_timeline(IAMTimelineObj_ *group)
    {
        if (!group || !tt_probe_com_iface(group, 3, true)) return;
        IAMTimelineGroup_ *grp = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = group->QueryInterface(IID_IAMTimelineGroup_, (void **)&grp); }
        if (qhr >= 0 && grp) {
            if (tt_probe_com_iface(grp, 4, true)) { tt::AppCall app; grp->SetTimeline(nullptr); }
            tt::com_release_safe(grp);
        }
    }

    ~AMTimelineImpl()
    {
        for (auto &g : groups_) detach_group_timeline(g.get());
        groups_.clear();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IAMTimeline_) {
            AddRef();
            *out = static_cast<IAMTimeline_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateEmptyNode(IAMTimelineObj_ **obj, DWORD type) override
    {
        if (!obj || !tt_mem_writable(obj, sizeof(*obj))) return E_POINTER;
        if (type != 1 && type != 2 && type != 4 && type != 8 && type != 16 && type != 128) return E_INVALIDARG;
        *obj = new (std::nothrow) AMTimelineObjImpl(type, nullptr);
        return *obj ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI AddGroup(IAMTimelineObj_ *group) override
    {
        if (!tt_probe_com_iface(group, 3, true)) return E_POINTER;
        IAMTimelineGroup_ *grp = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = group->QueryInterface(IID_IAMTimelineGroup_, (void **)&grp); }
        if (qhr >= 0 && grp) {
            if (tt_probe_com_iface(grp, 4, true)) { tt::AppCall app; grp->SetTimeline(this); }
            tt::com_release_safe(grp);
        }
        std::shared_ptr<IAMTimelineObj_> sp = make_com_shared(group);
        pthread_mutex_lock(&lock_);
        groups_.push_back(std::move(sp));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI RemGroupFromList(IAMTimelineObj_ *group) override
    {
        if (!group) return E_POINTER;
        std::shared_ptr<IAMTimelineObj_> removed;
        pthread_mutex_lock(&lock_);
        for (auto it = groups_.begin(); it != groups_.end(); ++it) {
            if (it->get() == group) { removed = std::move(*it); groups_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (removed) detach_group_timeline(removed.get());
        return removed ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetGroup(IAMTimelineObj_ **group, LONG index) override
    {
        if (!group || !tt_mem_writable(group, sizeof(*group))) return E_POINTER;
        *group = nullptr;
        if (index < 0) return E_INVALIDARG;
        std::shared_ptr<IAMTimelineObj_> sp;
        pthread_mutex_lock(&lock_);
        if ((size_t)index >= groups_.size()) { pthread_mutex_unlock(&lock_); return E_INVALIDARG; }
        sp = groups_[(size_t)index];
        pthread_mutex_unlock(&lock_);
        *group = sp.get();
        if (sp) sp->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetGroupCount(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        LONG n;
        { tt::ScopedLock l(lock_); n = (LONG)groups_.size(); }
        return tt_poke(count, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ClearAllGroups() override
    {
        std::vector<std::shared_ptr<IAMTimelineObj_>> tmp;
        pthread_mutex_lock(&lock_);
        tmp.swap(groups_);
        pthread_mutex_unlock(&lock_);
        for (auto &g : tmp) detach_group_timeline(g.get());
        return S_OK;
    }
    HRESULT WINAPI GetInsertMode(LONG *mode) override { return locked_poke_field(lock_, insert_mode_, mode); }
    HRESULT WINAPI SetInsertMode(LONG mode) override { pthread_mutex_lock(&lock_); insert_mode_ = mode; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI EnableTransitions(BOOL en) override { pthread_mutex_lock(&lock_); transitions_ = en ? TRUE : FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI TransitionsEnabled(BOOL *en) override { return locked_poke_field(lock_, transitions_, en); }
    HRESULT WINAPI EnableEffects(BOOL en) override { pthread_mutex_lock(&lock_); effects_ = en ? TRUE : FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI EffectsEnabled(BOOL *en) override { return locked_poke_field(lock_, effects_, en); }
    HRESULT WINAPI SetInterestRange(REFERENCE_TIME, REFERENCE_TIME) override { return S_OK; }
    HRESULT WINAPI GetDuration(REFERENCE_TIME *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *d = 0; return S_OK; }
    HRESULT WINAPI GetDuration2(double *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *d = 0.0; return S_OK; }
    HRESULT WINAPI SetDefaultFPS(double fps) override { if (!std::isfinite(fps) || fps <= 0.0) return E_INVALIDARG; pthread_mutex_lock(&lock_); fps_ = fps; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI GetDefaultFPS(double *fps) override { return locked_poke_field(lock_, fps_, fps); }
    HRESULT WINAPI IsDirty(BOOL *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; *d = FALSE; return S_OK; }
    HRESULT WINAPI GetDirtyRange(REFERENCE_TIME *a, REFERENCE_TIME *b) override
    {
        if (a && !tt_mem_writable(a, sizeof(*a))) return E_POINTER;
        if (b && !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
        if (a) *a = 0;
        if (b) *b = 0;
        return S_OK;
    }
    HRESULT WINAPI GetCountOfType(LONG, LONG *v, LONG *vc, DWORD) override
    {
        if (v && !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        if (vc && !tt_mem_writable(vc, sizeof(*vc))) return E_POINTER;
        if (v) *v = 0;
        if (vc) *vc = 0;
        return S_OK;
    }
    HRESULT WINAPI ValidateSourceNames(LONG, tt::IUnknown *, LONG_PTR) override { return S_OK; }
    HRESULT WINAPI SetDefaultTransition(GUID *g) override { GUID v{}; if (!g || !tt_mem_readable(g, sizeof(GUID)) || !tt_peek_copy(&v, g, sizeof(v))) return E_POINTER; tt::ScopedLock l(lock_); def_trans_ = v; return S_OK; }
    HRESULT WINAPI GetDefaultTransition(GUID *g) override { return locked_poke_field(lock_, def_trans_, g); }
    HRESULT WINAPI SetDefaultEffect(GUID *g) override { GUID v{}; if (!g || !tt_mem_readable(g, sizeof(GUID)) || !tt_peek_copy(&v, g, sizeof(v))) return E_POINTER; tt::ScopedLock l(lock_); def_eff_ = v; return S_OK; }
    HRESULT WINAPI GetDefaultEffect(GUID *g) override { return locked_poke_field(lock_, def_eff_, g); }
    HRESULT WINAPI SetDefaultTransitionB(BSTR) override { return S_OK; }
    HRESULT WINAPI GetDefaultTransitionB(BSTR *b) override { if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; pthread_mutex_lock(&lock_); GUID g = def_trans_; pthread_mutex_unlock(&lock_); *b = alloc_bstr_u16(guid_to_u16(g)); return *b ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI SetDefaultEffectB(BSTR) override { return S_OK; }
    HRESULT WINAPI GetDefaultEffectB(BSTR *b) override { if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; pthread_mutex_lock(&lock_); GUID g = def_eff_; pthread_mutex_unlock(&lock_); *b = alloc_bstr_u16(guid_to_u16(g)); return *b ? S_OK : E_OUTOFMEMORY; }
};

static void parse_avi_all_streams(const std::vector<BYTE> &buf,
                                  std::vector<std::shared_ptr<AM_MEDIA_TYPE>> &found,
                                  std::vector<double> &fps_out,
                                  double &dur_out)
{
    if (buf.size() < 12 || memcmp(buf.data(), "RIFF", 4) != 0 || memcmp(buf.data() + 8, "AVI ", 4) != 0)
        return;
    auto parse_strl = [&](size_t pos, size_t end) {
        char fcc_type[4] = {};
        DWORD fcc_handler = 0, dw_scale = 0, dw_rate = 0, dw_length = 0;
        const BYTE *strf = nullptr;
        DWORD strf_sz = 0;
        while (pos + 8 <= end) {
            DWORD csz = 0;
            memcpy(&csz, buf.data() + pos + 4, 4);
            size_t data = pos + 8;
            if (csz > end - data) break;
            if (memcmp(buf.data() + pos, "strh", 4) == 0 && csz >= 36) {
                memcpy(fcc_type, buf.data() + data, 4);
                memcpy(&fcc_handler, buf.data() + data + 4, 4);
                memcpy(&dw_scale, buf.data() + data + 20, 4);
                memcpy(&dw_rate, buf.data() + data + 24, 4);
                memcpy(&dw_length, buf.data() + data + 32, 4);
            } else if (memcmp(buf.data() + pos, "strf", 4) == 0 && csz > 0) {
                strf = buf.data() + data;
                strf_sz = csz;
            }
            size_t step = (size_t)csz + (csz & 1u);
            if (step > end - data) break;
            pos = data + step;
        }
        if (!strf) return;
        if (memcmp(fcc_type, "vids", 4) == 0 && strf_sz >= sizeof(BITMAPINFOHEADER_)) {
            DWORD cb = (DWORD)sizeof(VIDEOINFOHEADER_) + (strf_sz > sizeof(BITMAPINFOHEADER_) ? (strf_sz - (DWORD)sizeof(BITMAPINFOHEADER_)) : 0);
            if (cb > 4096) cb = (DWORD)sizeof(VIDEOINFOHEADER_);
            std::vector<BYTE> pb(cb, 0);
            auto *vih = (VIDEOINFOHEADER_ *)pb.data();
            memcpy(&vih->bmiHeader, strf, cb - offsetof(VIDEOINFOHEADER_, bmiHeader));
            double fps = 0.0;
            if (dw_scale > 0 && dw_rate > 0) {
                fps = (double)dw_rate / (double)dw_scale;
                vih->AvgTimePerFrame = (REFERENCE_TIME)((uint64_t)dw_scale * 10000000ull / (uint64_t)dw_rate);
                if (dw_length > 0 && dur_out == 0.0)
                    dur_out = (double)dw_length * (double)dw_scale / (double)dw_rate;
            }
            DWORD fcc = vih->bmiHeader.biCompression ? vih->bmiHeader.biCompression : fcc_handler;
            AM_MEDIA_TYPE mt{};
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = fcc ? GUID{ fcc, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } } : MEDIASUBTYPE_RGB24;
            mt.bFixedSizeSamples = FALSE;
            mt.lSampleSize = 1;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = cb;
            mt.pbFormat = pb.data();
            HRESULT mhr = S_OK;
            auto sp = make_mt_shared(&mt, &mhr);
            if (sp) { found.push_back(std::move(sp)); fps_out.push_back(fps); }
        } else if (memcmp(fcc_type, "auds", 4) == 0 && strf_sz >= 16) {
            DWORD cb = strf_sz < sizeof(WAVEFORMATEX_DS) ? (DWORD)sizeof(WAVEFORMATEX_DS) : strf_sz;
            if (cb > 4096) cb = 4096;
            std::vector<BYTE> pb(cb, 0);
            memcpy(pb.data(), strf, strf_sz < cb ? strf_sz : cb);
            auto *wf = (WAVEFORMATEX_DS *)pb.data();
            WORD tag = wf->wFormatTag;
            AM_MEDIA_TYPE mt{};
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = (tag == 1) ? MEDIASUBTYPE_PCM : GUID{ (DWORD)tag, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = wf->nBlockAlign ? wf->nBlockAlign : 1;
            mt.formattype = kFORMAT_WaveFormatEx;
            mt.cbFormat = cb;
            mt.pbFormat = pb.data();
            HRESULT mhr = S_OK;
            auto sp = make_mt_shared(&mt, &mhr);
            if (sp) { found.push_back(std::move(sp)); fps_out.push_back(0.0); }
        }
    };
    auto scan = [&](auto &&self, size_t pos, size_t end, int depth) -> void {
        if (depth > 4) return;
        while (pos + 8 <= end) {
            DWORD csz = 0;
            memcpy(&csz, buf.data() + pos + 4, 4);
            size_t data = pos + 8;
            if (csz > end - data) break;
            if (memcmp(buf.data() + pos, "LIST", 4) == 0 && csz >= 4) {
                if (memcmp(buf.data() + data, "strl", 4) == 0)
                    parse_strl(data + 4, data + csz);
                else if (memcmp(buf.data() + data, "hdrl", 4) == 0)
                    self(self, data + 4, data + csz, depth + 1);
            }
            size_t step = (size_t)csz + (csz & 1u);
            if (step > end - data) break;
            pos = data + step;
        }
    };
    scan(scan, 12, buf.size(), 0);
}

class MediaDetImpl final : public tt::AggCom<MediaDetImpl, IMediaDet_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<IGraphBuilder_> graph_;
    std::shared_ptr<IBaseFilter_> filter_;
    std::u16string filename_;
    LONG cur_stream_ = 0;
    std::vector<std::shared_ptr<AM_MEDIA_TYPE>> streams_;
    std::vector<double> stream_fps_;
    double duration_ = 0.0;

    ~MediaDetImpl()
    {
        streams_.clear();
        stream_fps_.clear();
        filter_.reset();
        graph_.reset();
        pthread_mutex_destroy(&lock_);
    }

    static void scan_filter_streams(IBaseFilter_ *flt,
                                    std::vector<std::shared_ptr<AM_MEDIA_TYPE>> &found,
                                    std::vector<double> &fps_list,
                                    double &dur)
    {
        if (!flt || !tt_probe_com_slots(flt, { 10 })) return;
        tt::CallRefs refs;
        auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IEnumPins_ *ep = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = flt->EnumPins(&ep); }
        if (ehr < 0 || !ep) return;
        refs.hold(ep, rel_com);
        if (!tt_probe_com_slots(ep, { 3 })) return;
        for (;;) {
            IPin_ *pin = nullptr;
            HRESULT nhr;
            { tt::AppCall app; nhr = ep->Next(1, &pin, nullptr); }
            if (nhr != S_OK || !pin) break;
            refs.hold(pin, rel_com);
            if (!tt_probe_com_slots(pin, { 9, 12 })) { refs.undo(pin); continue; }
            PIN_DIRECTION dir = PINDIR_INPUT;
            HRESULT dhr;
            { tt::AppCall app; dhr = pin->QueryDirection(&dir); }
            if (dhr >= 0 && dir == PINDIR_OUTPUT) {
                IMediaSeeking_ *pms = nullptr;
                HRESULT sqhr = E_FAIL;
                if (dur == 0.0) { tt::AppCall app; sqhr = pin->QueryInterface(IID_IMediaSeeking, (void **)&pms); }
                if (dur == 0.0 && sqhr >= 0 && pms) {
                    refs.hold(pms, rel_com);
                    if (tt_probe_com_slots(pms, { 10 })) {
                        LONGLONG d = 0;
                        HRESULT ghr;
                        { tt::AppCall app; ghr = pms->GetDuration(&d); }
                        if (ghr >= 0 && d > 0) dur = (double)d / 1e7;
                    }
                    refs.undo(pms);
                }
                IAsyncReader_ *rdr = nullptr;
                bool parsed_container = false;
                HRESULT rqhr;
                { tt::AppCall app; rqhr = pin->QueryInterface(IID_IAsyncReader, (void **)&rdr); }
                if (rqhr >= 0 && rdr) {
                    refs.hold(rdr, rel_com);
                    if (tt_probe_com_slots(rdr, { 7, 8 })) {
                        LONGLONG total = 0, avail = 0;
                        HRESULT lhr;
                        { tt::AppCall app; lhr = rdr->Length(&total, &avail); }
                        if (lhr >= 0 && total > 0) {
                            size_t want = (size_t)(total < 65536 ? total : 65536);
                            BYTE *hbuf = (BYTE *)calloc(1, want);
                            if (hbuf) {
                                refs.hold(hbuf, free);
                                HRESULT shr;
                                { tt::AppCall app; shr = rdr->SyncRead(0, (LONG)want, hbuf); }
                                if (shr >= 0) {
                                    std::vector<BYTE> hdr(hbuf, hbuf + want);
                                    size_t before = found.size();
                                    parse_avi_all_streams(hdr, found, fps_list, dur);
                                    if (found.size() > before) {
                                        parsed_container = true;
                                    } else {
                                        AM_MEDIA_TYPE wmt{};
                                        if (parse_wave_header_mt(hdr, &wmt)) {
                                            HRESULT mhr = S_OK;
                                            auto sp = make_mt_shared(&wmt, &mhr);
                                            ds::mt_free(&wmt);
                                            if (sp) { found.push_back(std::move(sp)); fps_list.push_back(0.0); parsed_container = true; }
                                        }
                                    }
                                }
                                refs.undo(hbuf);
                            }
                        }
                    }
                    refs.undo(rdr);
                }
                if (!parsed_container) {
                    IEnumMediaTypes_ *emt = nullptr;
                    HRESULT mhr_e;
                    { tt::AppCall app; mhr_e = pin->EnumMediaTypes(&emt); }
                    if (mhr_e >= 0 && emt) {
                        refs.hold(emt, rel_com);
                        if (tt_probe_com_iface(emt, 4, true)) {
                            AM_MEDIA_TYPE *pmt = nullptr;
                            HRESULT mnhr;
                            { tt::AppCall app; mnhr = emt->Next(1, &pmt, nullptr); }
                            if (mnhr == S_OK && pmt) {
                                HRESULT mhr = S_OK;
                                auto copy = make_mt_shared(pmt, &mhr);
                                if (copy) {
                                    REFERENCE_TIME ft = ds::mt_frame_time(copy.get());
                                    fps_list.push_back(ft > 0 ? (1e7 / (double)ft) : 0.0);
                                    found.push_back(std::move(copy));
                                }
                                ds::mt_delete(pmt);
                            }
                        }
                        refs.undo(emt);
                    }
                }
            }
            refs.undo(pin);
        }
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IMediaDet_) {
            AddRef();
            *out = static_cast<IMediaDet_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI get_Filter(tt::IUnknown **pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        std::shared_ptr<IBaseFilter_> flt;
        pthread_mutex_lock(&lock_);
        flt = filter_;
        pthread_mutex_unlock(&lock_);
        *pVal = flt.get();
        if (!flt) return S_FALSE;
        tt::com_addref_safe(flt.get());
        return S_OK;
    }
    HRESULT WINAPI put_Filter(tt::IUnknown *newVal) override
    {
        if (!tt_probe_com_iface(newVal, 3, true)) return E_POINTER;
        tt::CallRefs refs;
        auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IBaseFilter_ *raw = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = newVal->QueryInterface(IID_IBaseFilter, (void **)&raw); }
        if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
        refs.hold(raw, rel_com);
        if (!tt_probe_com_slots(raw, { 4, 8, 10, 13 })) return E_NOINTERFACE;

        IGraphBuilder_ *raw_g = nullptr;
        hr = co_create_helper(CLSID_FilterGraph, IID_IGraphBuilder, (void **)&raw_g);
        if (hr < 0 || !raw_g) return hr < 0 ? hr : E_FAIL;
        refs.hold(raw_g, rel_com);
        hr = raw_g->AddFilter(raw, DSW("Source"));
        if (hr < 0) return hr;

        std::vector<std::shared_ptr<AM_MEDIA_TYPE>> found;
        std::vector<double> fps_list;
        double dur = 0.0;
        scan_filter_streams(raw, found, fps_list, dur);

        std::shared_ptr<IGraphBuilder_> g = make_com_shared(raw_g, false);
        refs.give(raw_g);
        std::shared_ptr<IBaseFilter_> next = make_com_shared(raw, false);
        refs.give(raw);

        std::shared_ptr<IGraphBuilder_> old_g;
        std::shared_ptr<IBaseFilter_> old_f;
        std::vector<std::shared_ptr<AM_MEDIA_TYPE>> old_s;
        pthread_mutex_lock(&lock_);
        old_g.swap(graph_); graph_.swap(g);
        old_f.swap(filter_); filter_.swap(next);
        old_s.swap(streams_); streams_.swap(found);
        stream_fps_.swap(fps_list);
        filename_.clear();
        cur_stream_ = 0;
        duration_ = dur;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_OutputStreams(LONG *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        LONG n;
        {
            tt::ScopedLock l(lock_);
            if (!filter_) return E_INVALIDARG;
            n = (LONG)streams_.size();
        }
        return tt_poke(pVal, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_CurrentStream(LONG *pVal) override
    {
        return locked_poke_field(lock_, cur_stream_, pVal);
    }
    HRESULT WINAPI put_CurrentStream(LONG newVal) override
    {
        pthread_mutex_lock(&lock_);
        if (newVal < 0 || (size_t)newVal >= streams_.size()) {
            pthread_mutex_unlock(&lock_);
            return E_INVALIDARG;
        }
        cur_stream_ = newVal;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_StreamType(GUID *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(GUID))) return E_POINTER;
        GUID g{};
        {
            tt::ScopedLock l(lock_);
            if (cur_stream_ < 0 || (size_t)cur_stream_ >= streams_.size()) return E_INVALIDARG;
            g = streams_[(size_t)cur_stream_]->majortype;
        }
        return tt_poke_copy(pVal, &g, sizeof(g)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_StreamTypeB(BSTR *pVal) override
    {
        GUID g{};
        HRESULT hr = get_StreamType(&g);
        if (hr < 0) return hr;
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = alloc_bstr_u16(guid_to_u16(g));
        return *pVal ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_StreamLength(double *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        double d;
        {
            tt::ScopedLock l(lock_);
            if (streams_.empty()) return E_INVALIDARG;
            d = duration_;
        }
        return tt_poke_copy(pVal, &d, sizeof(d)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Filename(BSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string f = filename_;
        pthread_mutex_unlock(&lock_);
        if (f.empty()) { *pVal = nullptr; return S_OK; }
        *pVal = alloc_bstr_u16(f);
        return *pVal ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Filename(BSTR newVal) override
    {
        if (!newVal) return E_POINTER;
        std::u16string path;
        if (!safe_read_wstr(newVal, 4096, &path)) return E_POINTER;
        tt::CallRefs refs;
        auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IGraphBuilder_ *raw_g = nullptr;
        HRESULT hr = co_create_helper(CLSID_FilterGraph, IID_IGraphBuilder, (void **)&raw_g);
        if (hr < 0 || !raw_g) return hr < 0 ? hr : E_FAIL;
        refs.hold(raw_g, rel_com);
        IBaseFilter_ *raw_src = nullptr;
        hr = raw_g->AddSourceFilter((const WCHAR *)path.c_str(), DSW("Source"), &raw_src);
        if (hr < 0) return hr;
        if (raw_src) refs.hold(raw_src, rel_com);

        std::vector<std::shared_ptr<AM_MEDIA_TYPE>> found;
        std::vector<double> fps_list;
        double dur = 0.0;
        IMediaSeeking_ *ms = nullptr;
        if (raw_g->QueryInterface(IID_IMediaSeeking, (void **)&ms) >= 0 && ms) {
            refs.hold(ms, rel_com);
            LONGLONG d = 0;
            if (ms->GetDuration(&d) >= 0 && d > 0) dur = (double)d / 1e7;
            refs.undo(ms);
        }
        scan_filter_streams(raw_src, found, fps_list, dur);

        std::shared_ptr<IGraphBuilder_> g = make_com_shared(raw_g, false);
        refs.give(raw_g);
        std::shared_ptr<IBaseFilter_> src = make_com_shared(raw_src, false);
        if (raw_src) refs.give(raw_src);

        std::shared_ptr<IGraphBuilder_> old_g;
        std::shared_ptr<IBaseFilter_> old_f;
        std::vector<std::shared_ptr<AM_MEDIA_TYPE>> old_s;
        pthread_mutex_lock(&lock_);
        old_g.swap(graph_); graph_.swap(g);
        old_f.swap(filter_); filter_.swap(src);
        old_s.swap(streams_); streams_.swap(found);
        stream_fps_.swap(fps_list);
        filename_ = std::move(path);
        cur_stream_ = 0;
        duration_ = dur;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetBitmapBits(double, LONG *pBufferSize, char *pBuffer, LONG Width, LONG Height) override
    {
        if (Width <= 0 || Height <= 0) return E_INVALIDARG;
        if (!pBufferSize && !pBuffer) return E_POINTER;
        if (pBufferSize && !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) return E_POINTER;
        uint64_t stride = 0, img_sz = 0;
        if (!tt_dib_size((uint64_t)(uint32_t)Width, (uint64_t)(uint32_t)Height, 24, &stride, &img_sz, 0x3FFFFFFFULL))
            return E_OUTOFMEMORY;
        uint64_t total = sizeof(BITMAPINFOHEADER_) + img_sz;
        if (total > (uint64_t)INT32_MAX) return E_OUTOFMEMORY;
        if (pBufferSize) *pBufferSize = (LONG)total;
        if (!pBuffer) return S_OK;
        if (!tt_mem_writable(pBuffer, (size_t)total)) return E_POINTER;
        memset(pBuffer, 0, (size_t)total);
        BITMAPINFOHEADER_ bih{};
        bih.biSize = sizeof(bih);
        bih.biWidth = Width;
        bih.biHeight = Height;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biSizeImage = (DWORD)img_sz;
        memcpy(pBuffer, &bih, sizeof(bih));
        return S_OK;
    }
    HRESULT WINAPI WriteBitmapBits(double, LONG Width, LONG Height, BSTR Filename) override
    {
        if (Width <= 0 || Height <= 0) return E_INVALIDARG;
        if (!Filename) return E_POINTER;
        std::u16string path;
        if (!safe_read_wstr(Filename, 4096, &path) || path.empty()) return E_INVALIDARG;
        uint64_t stride = 0, img_sz = 0;
        if (!tt_dib_size((uint64_t)(uint32_t)Width, (uint64_t)(uint32_t)Height, 24, &stride, &img_sz, 0x3FFFFFFFULL))
            return E_OUTOFMEMORY;
        uint64_t dib_sz = sizeof(BITMAPINFOHEADER_) + img_sz;
        if (dib_sz > (uint64_t)INT32_MAX) return E_OUTOFMEMORY;
        typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        auto cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
        auto wf = (wf_t)tt_builtin_lookup("kernel32", "WriteFile");
        auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
        if (!cf || !wf || !ch) return E_FAIL;
        HANDLE h = cf((const WCHAR *)path.c_str(), 0x40000000u, 0, nullptr, 2u /* CREATE_ALWAYS */, 0x80u, nullptr);
        if (h == INVALID_HANDLE_VALUE) return E_FAIL;
        struct __attribute__((packed)) BmpFileHdr { WORD bfType; DWORD bfSize; WORD bfRes1, bfRes2; DWORD bfOffBits; } bfh{};
        bfh.bfType = 0x4D42u;
        bfh.bfSize = (DWORD)(sizeof(bfh) + (size_t)dib_sz);
        bfh.bfOffBits = (DWORD)(sizeof(bfh) + sizeof(BITMAPINFOHEADER_));
        BITMAPINFOHEADER_ bih{};
        bih.biSize = sizeof(bih);
        bih.biWidth = Width;
        bih.biHeight = Height;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biSizeImage = (DWORD)img_sz;
        DWORD wr = 0;
        BOOL ok = wf(h, &bfh, sizeof(bfh), &wr, nullptr) && wr == sizeof(bfh) &&
                  wf(h, &bih, sizeof(bih), &wr, nullptr) && wr == sizeof(bih);
        BYTE zeros[4096] = {};
        uint64_t rem = img_sz;
        while (ok && rem > 0) {
            DWORD chunk = rem > sizeof(zeros) ? (DWORD)sizeof(zeros) : (DWORD)rem;
            wr = 0;
            ok = wf(h, zeros, chunk, &wr, nullptr) && wr == chunk;
            rem -= chunk;
        }
        ch(h);
        return ok ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_StreamMediaType(AM_MEDIA_TYPE *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        std::shared_ptr<AM_MEDIA_TYPE> cur;
        pthread_mutex_lock(&lock_);
        if (cur_stream_ < 0 || (size_t)cur_stream_ >= streams_.size()) {
            pthread_mutex_unlock(&lock_);
            return E_INVALIDARG;
        }
        cur = streams_[(size_t)cur_stream_];
        pthread_mutex_unlock(&lock_);
        return safe_mt_copy(pVal, cur.get());
    }
    HRESULT WINAPI GetSampleGrabber(tt::IUnknown **ppVal) override
    {
        if (!ppVal || !tt_mem_writable(ppVal, sizeof(*ppVal))) return E_POINTER;
        return co_create_helper(CLSID_SampleGrabber, IID_ISampleGrabber, (void **)ppVal);
    }
    HRESULT WINAPI get_FrameRate(double *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        double fps;
        {
            tt::ScopedLock l(lock_);
            if (cur_stream_ < 0 || (size_t)cur_stream_ >= streams_.size()) return E_INVALIDARG;
            if (streams_[(size_t)cur_stream_]->majortype != MEDIATYPE_Video)
                return (HRESULT)0x80040200 /* VFW_E_INVALIDMEDIATYPE */;
            fps = ((size_t)cur_stream_ < stream_fps_.size()) ? stream_fps_[(size_t)cur_stream_] : 0.0;
        }
        return tt_poke_copy(pVal, &fps, sizeof(fps)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI EnterBitmapGrabMode(double) override { return S_OK; }
};

/* ================================================================== vidreszr: CResizerDMO */

class CResizerDMOImpl;
class ResizerPropsTearOff final : public IWMResizerProps_ {
public:
    CResizerDMOImpl *owner_;
    explicit ResizerPropsTearOff(CResizerDMOImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetResizerQuality(LONG lquality) override;
    HRESULT WINAPI SetInterlaceMode(LONG lmode) override;
    HRESULT WINAPI SetClipRegion(LONG sx, LONG sy, LONG sw, LONG sh) override;
    HRESULT WINAPI SetFullCropRegion(LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG) override;
    HRESULT WINAPI GetFullCropRegion(LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *) override;
};

class CResizerDMOImpl final : public tt::AggCom<CResizerDMOImpl, IMediaObject_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<AM_MEDIA_TYPE> in_mt_, out_mt_;
    LONG src_x_ = 0, src_y_ = 0, src_w_ = 0, src_h_ = 0;
    LONG dst_x_ = 0, dst_y_ = 0, dst_w_ = 0, dst_h_ = 0;
    LONG interlace_ = 0;
    LONG quality_ = 0;
    ResizerPropsTearOff props_{ this };

    ~CResizerDMOImpl()
    {
        in_mt_.reset();
        out_mt_.reset();
        pthread_mutex_destroy(&lock_);
    }

    static bool supported_subtype(const GUID &sub)
    {
        return sub == MEDIASUBTYPE_RGB32 || sub == MEDIASUBTYPE_RGB24 || sub == MEDIASUBTYPE_RGB565 ||
               sub == MEDIASUBTYPE_RGB555 || sub == MEDIASUBTYPE_YUY2 || sub == MEDIASUBTYPE_NV12 ||
               sub == MEDIASUBTYPE_YV12 || sub == MEDIASUBTYPE_IYUV || sub == MEDIASUBTYPE_I420;
    }

    static const GUID *subtype_at(DWORD idx)
    {
        static const GUID *const subs[] = {
            &MEDIASUBTYPE_RGB32, &MEDIASUBTYPE_RGB24, &MEDIASUBTYPE_YUY2,
            &MEDIASUBTYPE_NV12, &MEDIASUBTYPE_YV12, &MEDIASUBTYPE_I420
        };
        return idx < (sizeof(subs) / sizeof(*subs)) ? subs[idx] : nullptr;
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IMediaObject_) {
            AddRef();
            *out = static_cast<IMediaObject_ *>(this);
            return S_OK;
        }
        if (g == IID_IWMResizerProps_) {
            AddRef();
            *out = static_cast<IWMResizerProps_ *>(&props_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetStreamCount(DWORD *pcIn, DWORD *pcOut) override
    {
        if (!pcIn || !pcOut || !tt_mem_writable(pcIn, sizeof(*pcIn)) || !tt_mem_writable(pcOut, sizeof(*pcOut)))
            return E_POINTER;
        *pcIn = 1;
        *pcOut = 1;
        return S_OK;
    }
    HRESULT WINAPI GetInputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        *flags = 0x7; /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | FIXED_SAMPLE_SIZE */
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD idx, DWORD *flags) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        *flags = 0x7;
        return S_OK;
    }
    HRESULT WINAPI GetInputType(DWORD idx, DWORD type_idx, AM_MEDIA_TYPE *pmt) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        const GUID *sub = subtype_at(type_idx);
        if (!sub) return DMO_E_NO_MORE_ITEMS_;
        if (pmt) {
            if (!tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
            memset(pmt, 0, sizeof(*pmt));
            pmt->majortype = MEDIATYPE_Video;
            pmt->subtype = *sub;
            pmt->bFixedSizeSamples = TRUE;
        }
        return S_OK;
    }
    HRESULT WINAPI GetOutputType(DWORD idx, DWORD type_idx, AM_MEDIA_TYPE *pmt) override
    {
        return GetInputType(idx, type_idx, pmt);
    }
    HRESULT WINAPI SetInputType(DWORD idx, const AM_MEDIA_TYPE *pmt, DWORD flags) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (flags & 2 /* DMO_SET_TYPEF_CLEAR */) {
            std::shared_ptr<AM_MEDIA_TYPE> old;
            pthread_mutex_lock(&lock_);
            old.swap(in_mt_);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        if (!pmt || !tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
        if (pmt->majortype != MEDIATYPE_Video || !supported_subtype(pmt->subtype)) return DMO_E_INVALIDTYPE_;
        if (flags & 1 /* DMO_SET_TYPEF_TEST_ONLY */) return S_OK;
        HRESULT hr = S_OK;
        std::shared_ptr<AM_MEDIA_TYPE> next = make_mt_shared(pmt, &hr);
        if (hr < 0) return hr;
        std::shared_ptr<AM_MEDIA_TYPE> old;
        pthread_mutex_lock(&lock_);
        old.swap(in_mt_);
        in_mt_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD idx, const AM_MEDIA_TYPE *pmt, DWORD flags) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (flags & 2 /* DMO_SET_TYPEF_CLEAR */) {
            std::shared_ptr<AM_MEDIA_TYPE> old;
            pthread_mutex_lock(&lock_);
            old.swap(out_mt_);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        if (!pmt || !tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
        if (pmt->majortype != MEDIATYPE_Video || !supported_subtype(pmt->subtype)) return DMO_E_INVALIDTYPE_;
        if (flags & 1 /* DMO_SET_TYPEF_TEST_ONLY */) return S_OK;
        HRESULT hr = S_OK;
        std::shared_ptr<AM_MEDIA_TYPE> next = make_mt_shared(pmt, &hr);
        if (hr < 0) return hr;
        std::shared_ptr<AM_MEDIA_TYPE> old;
        pthread_mutex_lock(&lock_);
        old.swap(out_mt_);
        out_mt_.swap(next);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD idx, AM_MEDIA_TYPE *pmt) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
        std::shared_ptr<AM_MEDIA_TYPE> cur;
        pthread_mutex_lock(&lock_);
        cur = in_mt_;
        pthread_mutex_unlock(&lock_);
        if (!cur) return DMO_E_TYPE_NOT_SET_;
        return safe_mt_copy(pmt, cur.get());
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD idx, AM_MEDIA_TYPE *pmt) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
        std::shared_ptr<AM_MEDIA_TYPE> cur;
        pthread_mutex_lock(&lock_);
        cur = out_mt_;
        pthread_mutex_unlock(&lock_);
        if (!cur) return DMO_E_TYPE_NOT_SET_;
        return safe_mt_copy(pmt, cur.get());
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD idx, DWORD *sz, DWORD *look, DWORD *align) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!sz || !look || !align || !tt_mem_writable(sz, sizeof(*sz)) ||
            !tt_mem_writable(look, sizeof(*look)) || !tt_mem_writable(align, sizeof(*align)))
            return E_POINTER;
        std::shared_ptr<AM_MEDIA_TYPE> cur;
        pthread_mutex_lock(&lock_);
        cur = in_mt_;
        pthread_mutex_unlock(&lock_);
        if (!cur) return DMO_E_TYPE_NOT_SET_;
        *sz = cur->lSampleSize ? cur->lSampleSize : 4096;
        *look = 0;
        *align = 1;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD idx, DWORD *sz, DWORD *align) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!sz || !align || !tt_mem_writable(sz, sizeof(*sz)) || !tt_mem_writable(align, sizeof(*align)))
            return E_POINTER;
        std::shared_ptr<AM_MEDIA_TYPE> cur;
        pthread_mutex_lock(&lock_);
        cur = out_mt_;
        pthread_mutex_unlock(&lock_);
        if (!cur) return DMO_E_TYPE_NOT_SET_;
        *sz = cur->lSampleSize ? cur->lSampleSize : 4096;
        *align = 1;
        return S_OK;
    }
    HRESULT WINAPI GetInputMaxLatency(DWORD idx, REFERENCE_TIME *lat) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!lat || !tt_mem_writable(lat, sizeof(*lat))) return E_POINTER;
        *lat = 0;
        return S_OK;
    }
    HRESULT WINAPI SetInputMaxLatency(DWORD idx, REFERENCE_TIME) override
    {
        return idx == 0 ? S_OK : DMO_E_INVALIDSTREAMINDEX_;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
    HRESULT WINAPI Discontinuity(DWORD idx) override { return idx == 0 ? S_OK : DMO_E_INVALIDSTREAMINDEX_; }
    HRESULT WINAPI AllocateStreamingResources() override { return S_OK; }
    HRESULT WINAPI FreeStreamingResources() override { return S_OK; }
    HRESULT WINAPI GetInputStatus(DWORD idx, DWORD *flags) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        *flags = 1; /* DMO_INPUT_STATUSF_ACCEPT_DATA */
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD idx, IMediaBuffer_ *buf, DWORD, REFERENCE_TIME, REFERENCE_TIME) override
    {
        if (idx != 0) return DMO_E_INVALIDSTREAMINDEX_;
        if (!tt_probe_com_iface(buf, 3, true)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        bool ok = in_mt_ && out_mt_;
        pthread_mutex_unlock(&lock_);
        return ok ? S_OK : DMO_E_TYPE_NOT_SET_;
    }
    HRESULT WINAPI ProcessOutput(DWORD, DWORD cOut, DMO_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        if (status && !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        if (cOut != 1) return E_INVALIDARG;
        if (!bufs || !tt_mem_writable(bufs, sizeof(DMO_OUTPUT_DATA_BUFFER_))) return E_POINTER;
        bufs[0].dwStatus = 0;
        if (status) *status = 0;
        return S_FALSE;
    }
    HRESULT WINAPI Lock(LONG) override { return S_OK; }
};

HRESULT WINAPI ResizerPropsTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI ResizerPropsTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI ResizerPropsTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI ResizerPropsTearOff::SetResizerQuality(LONG lquality)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->quality_ = lquality;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI ResizerPropsTearOff::SetInterlaceMode(LONG lmode)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->interlace_ = lmode;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI ResizerPropsTearOff::SetClipRegion(LONG sx, LONG sy, LONG sw, LONG sh)
{
    if (sw < 0 || sh < 0) return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    owner_->src_x_ = sx; owner_->src_y_ = sy; owner_->src_w_ = sw; owner_->src_h_ = sh;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI ResizerPropsTearOff::SetFullCropRegion(LONG sx, LONG sy, LONG sw, LONG sh, LONG dx, LONG dy, LONG dw, LONG dh)
{
    if (sw < 0 || sh < 0 || dw < 0 || dh < 0) return E_INVALIDARG;
    pthread_mutex_lock(&owner_->lock_);
    owner_->src_x_ = sx; owner_->src_y_ = sy; owner_->src_w_ = sw; owner_->src_h_ = sh;
    owner_->dst_x_ = dx; owner_->dst_y_ = dy; owner_->dst_w_ = dw; owner_->dst_h_ = dh;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI ResizerPropsTearOff::GetFullCropRegion(LONG *sx, LONG *sy, LONG *sw, LONG *sh, LONG *dx, LONG *dy, LONG *dw, LONG *dh)
{
    if (!sx || !sy || !sw || !sh || !dx || !dy || !dw || !dh ||
        !tt_mem_writable(sx, sizeof(*sx)) || !tt_mem_writable(sy, sizeof(*sy)) ||
        !tt_mem_writable(sw, sizeof(*sw)) || !tt_mem_writable(sh, sizeof(*sh)) ||
        !tt_mem_writable(dx, sizeof(*dx)) || !tt_mem_writable(dy, sizeof(*dy)) ||
        !tt_mem_writable(dw, sizeof(*dw)) || !tt_mem_writable(dh, sizeof(*dh)))
        return E_POINTER;
    LONG v[8];
    {
        tt::ScopedLock l(owner_->lock_);
        v[0] = owner_->src_x_; v[1] = owner_->src_y_; v[2] = owner_->src_w_; v[3] = owner_->src_h_;
        v[4] = owner_->dst_x_; v[5] = owner_->dst_y_; v[6] = owner_->dst_w_; v[7] = owner_->dst_h_;
    }
    if (!tt_poke(sx, v[0]) || !tt_poke(sy, v[1]) || !tt_poke(sw, v[2]) || !tt_poke(sh, v[3]) ||
        !tt_poke(dx, v[4]) || !tt_poke(dy, v[5]) || !tt_poke(dw, v[6]) || !tt_poke(dh, v[7]))
        return E_POINTER;
    return S_OK;
}

/* ================================================================== wmp: WindowsMediaPlayer */

static std::u16string wmp_default_media_name(const std::u16string &url)
{
    if (url.empty()) return {};
    size_t scheme_pos = url.find(u"://");
    size_t start = 0;
    if (scheme_pos != std::u16string::npos) {
        std::u16string scheme = url.substr(0, scheme_pos);
        bool is_file = u16_ieq(scheme, u"file");
        size_t after = scheme_pos + 3;
        if (is_file) {
            while (after < url.size() && (url[after] == u'/' || url[after] == u'\\')) ++after;
            start = after;
        } else {
            size_t slash = url.find(u'/', after);
            if (slash == std::u16string::npos) {
                return url.substr(after);
            }
            start = after;
        }
    }
    size_t sep = url.find_last_of(u"/\\");
    size_t base = (sep != std::u16string::npos && sep >= start) ? (sep + 1) : start;
    std::u16string name = url.substr(base);
    size_t dot = name.rfind(u'.');
    if (dot != std::u16string::npos) name.resize(dot);
    return name;
}

static double wmp_probe_mp3_duration(const std::u16string &url)
{
    if (url.empty()) return 0.0;
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *gfs_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto fn_cfw = (cfw_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto fn_gfs = (gfs_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto fn_rf  = (rf_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto fn_ch  = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!fn_cfw || !fn_gfs || !fn_rf || !fn_ch) return 0.0;
    HANDLE h = fn_cfw((const WCHAR *)url.c_str(), 0x80000000u /* GENERIC_READ */, 7 /* SHARE_ALL */,
                      nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(uintptr_t)-1 || !h) return 0.0;
    int64_t fsz = 0;
    uint8_t buf[8192];
    DWORD got = 0;
    bool ok = fn_gfs(h, &fsz) && fsz > 0 && fn_rf(h, buf, sizeof(buf), &got, nullptr) && got >= 4;
    fn_ch(h);
    if (!ok) return 0.0;
    size_t off = 0;
    if (got >= 10 && buf[0] == 'I' && buf[1] == 'D' && buf[2] == '3') {
        size_t id3 = (((size_t)(buf[6] & 0x7F)) << 21) | (((size_t)(buf[7] & 0x7F)) << 14) |
                     (((size_t)(buf[8] & 0x7F)) << 7) | ((size_t)(buf[9] & 0x7F));
        off = 10 + id3;
    }
    static const int k_br_v1_l3[16] = { 0,32,40,48,56,64,80,96,112,128,160,192,224,256,320,0 };
    static const int k_br_v2_l3[16] = { 0,8,16,24,32,40,48,56,64,80,96,112,128,144,160,0 };
    for (size_t i = off; i + 4 <= got; ++i) {
        if (buf[i] == 0xFF && (buf[i + 1] & 0xE0) == 0xE0) {
            int ver = (buf[i + 1] >> 3) & 3;
            int layer = (buf[i + 1] >> 1) & 3;
            int bi = (buf[i + 2] >> 4) & 0xF;
            int sri = (buf[i + 2] >> 2) & 3;
            if (ver == 1 || layer == 0 || bi == 0 || bi == 15 || sri == 3) continue;
            int kbps = (ver == 3) ? k_br_v1_l3[bi] : k_br_v2_l3[bi];
            if (kbps > 0 && fsz > (int64_t)i)
                return (double)(fsz - (int64_t)i) * 8.0 / ((double)kbps * 1000.0);
        }
    }
    return 0.0;
}

} // namespace tt_dshow_ext
namespace tt {
template <> inline constexpr const GUID *disp_iid<tt_dshow_ext::IWMPMedia_> = &tt_dshow_ext::IID_IWMPMedia_;
template <> inline constexpr const GUID *disp_iid<tt_dshow_ext::IWMPPlaylist_> = &tt_dshow_ext::IID_IWMPPlaylist_;
} // namespace tt
namespace tt_dshow_ext {

/* VT_R8 double property/method helpers for WMP (disp_table.h maps double to VT_DATE). */
template <auto M, class C>
static HRESULT wmp_get_r8_call(void *self, VARIANT *const *, VARIANT *res, DISPID, size_t *)
{
    double v = 0.0;
    HRESULT hr = (static_cast<C *>(self)->*M)(&v);
    if (hr >= 0) { res->vt = VT_R8; res->dblVal = v; }
    return hr;
}
template <auto M, class C>
static HRESULT wmp_put_r8_call(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    VARIANT v; tt_VariantInit(&v);
    HRESULT hr = tt_VariantCopyInd(&v, args[0]);
    if (hr >= 0 && v.vt == VT_ERROR && v.scode == tt::DISP_E_PARAMNOTFOUND_) hr = tt::DISP_E_PARAMNOTOPTIONAL_;
    if (hr >= 0) hr = tt_VariantChangeType(&v, &v, 0, VT_R8);
    double d = v.dblVal;
    tt_VariantClear(&v);
    if (hr < 0) { *bad = 0; return hr; }
    return (static_cast<C *>(self)->*M)(d);
}
template <auto M, class C>
static HRESULT wmp_get_r8_i4_call(void *self, VARIANT *const *args, VARIANT *res, DISPID, size_t *bad)
{
    VARIANT v; tt_VariantInit(&v);
    HRESULT hr = tt_VariantCopyInd(&v, args[0]);
    if (hr >= 0 && v.vt == VT_ERROR && v.scode == tt::DISP_E_PARAMNOTFOUND_) hr = tt::DISP_E_PARAMNOTOPTIONAL_;
    if (hr >= 0) hr = tt_VariantChangeType(&v, &v, 0, VT_I4);
    LONG idx = v.lVal;
    tt_VariantClear(&v);
    if (hr < 0) { *bad = 0; return hr; }
    double out = 0.0;
    hr = (static_cast<C *>(self)->*M)(idx, &out);
    if (hr >= 0) { res->vt = VT_R8; res->dblVal = out; }
    return hr;
}
template <class C, auto M> consteval tt::DispMember wmp_disp_get_r8(const char *sig, DISPID id)
{ return tt::disp_custom(sig, id, tt::DISP_GET, &wmp_get_r8_call<M, C>); }
template <class C, auto M> consteval tt::DispMember wmp_disp_put_r8(const char *sig, DISPID id)
{ return { sig, id, tt::DISP_PUT, 1, &wmp_put_r8_call<M, C> }; }
template <class C, auto M> consteval tt::DispMember wmp_disp_method_r8_i4(const char *sig, DISPID id)
{ return tt::disp_custom(sig, id, tt::DISP_METHOD, &wmp_get_r8_i4_call<M, C>); }

#define WMP_DISPATCH_BY_NAME(I, table)                                                                                       \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; *n = 0; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti && tt_mem_writable(ti, sizeof(*ti))) *ti = nullptr; return E_NOTIMPL; } \
    TT_DISPATCH_BY_NAME(I, table)

static constexpr tt::DispMember kWmpMediaDisp[] = {
    TT_DISP_GET(IWMPMedia_, sourceURL, 751),
    TT_DISP_GET(IWMPMedia_, imageSourceWidth, 752),
    TT_DISP_GET(IWMPMedia_, imageSourceHeight, 753),
    TT_DISP_GET(IWMPMedia_, markerCount, 754),
    wmp_disp_method_r8_i4<IWMPMedia_, &IWMPMedia_::getMarkerTime>("getMarkerTime MarkerNum", 755),
    TT_DISP_METHOD(IWMPMedia_, getMarkerName, " MarkerNum", 756),
    wmp_disp_get_r8<IWMPMedia_, &IWMPMedia_::get_duration>("duration", 757),
    TT_DISP_GET(IWMPMedia_, durationString, 758),
    TT_DISP_GET(IWMPMedia_, attributeCount, 759),
    TT_DISP_METHOD(IWMPMedia_, getAttributeName, " lIndex", 760),
    TT_DISP_METHOD(IWMPMedia_, getItemInfo, " bstrItemName", 761),
    TT_DISP_METHOD(IWMPMedia_, setItemInfo, " bstrItemName bstrVal", 762),
    tt::disp_get<&IWMPMedia_::get_isIdentical>("isIdentical pIWMPMedia", 763),
    TT_DISP_PROP(IWMPMedia_, name, 764),
    TT_DISP_METHOD(IWMPMedia_, getItemInfoByAtom, " lAtom", 765),
    TT_DISP_METHOD(IWMPMedia_, isMemberOf, " pPlaylist", 766),
    TT_DISP_METHOD(IWMPMedia_, isReadOnlyItem, " bstrItemName", 767),
};
static constexpr tt::DispTable kWmpMediaTable = { kWmpMediaDisp, std::size(kWmpMediaDisp) };

static constexpr tt::DispMember kWmpPlaylistDisp[] = {
    TT_DISP_GET(IWMPPlaylist_, count, 201),
    TT_DISP_PROP(IWMPPlaylist_, name, 202),
    TT_DISP_METHOD(IWMPPlaylist_, getItemInfo, " bstrName", 203),
    TT_DISP_METHOD(IWMPPlaylist_, setItemInfo, " bstrName bstrValue", 204),
    TT_DISP_METHOD(IWMPPlaylist_, clear, "", 205),
    TT_DISP_METHOD(IWMPPlaylist_, insertItem, " lIndex pIWMPMedia", 206),
    TT_DISP_METHOD(IWMPPlaylist_, appendItem, " pIWMPMedia", 207),
    TT_DISP_METHOD(IWMPPlaylist_, removeItem, " pIWMPMedia", 208),
    TT_DISP_METHOD(IWMPPlaylist_, moveItem, " lIndexOld lIndexNew", 209),
    TT_DISP_GET(IWMPPlaylist_, attributeCount, 210),
    tt::disp_get<&IWMPPlaylist_::get_attributeName>("attributeName lIndex", 211),
    tt::disp_get<&IWMPPlaylist_::get_item>("item lIndex", 212),
    tt::disp_get<&IWMPPlaylist_::get_isIdentical>("isIdentical pIWMPPlaylist", 213),
};
static constexpr tt::DispTable kWmpPlaylistTable = { kWmpPlaylistDisp, std::size(kWmpPlaylistDisp) };

static constexpr tt::DispMember kWmpControlsDisp[] = {
    TT_DISP_METHOD(IWMPControls_, play, "", 51),
    TT_DISP_METHOD(IWMPControls_, stop, "", 52),
    TT_DISP_METHOD(IWMPControls_, pause, "", 53),
    TT_DISP_METHOD(IWMPControls_, fastForward, "", 54),
    TT_DISP_METHOD(IWMPControls_, fastReverse, "", 55),
    wmp_disp_get_r8<IWMPControls_, &IWMPControls_::get_currentPosition>("currentPosition", 56),
    wmp_disp_put_r8<IWMPControls_, &IWMPControls_::put_currentPosition>("currentPosition", 56),
    TT_DISP_GET(IWMPControls_, currentPositionString, 57),
    TT_DISP_METHOD(IWMPControls_, next, "", 58),
    TT_DISP_METHOD(IWMPControls_, previous, "", 59),
    TT_DISP_PROP(IWMPControls_, currentItem, 60),
    TT_DISP_PROP(IWMPControls_, currentMarker, 61),
    tt::disp_get<&IWMPControls_::get_isAvailable>("isAvailable bstrItem", 62),
    TT_DISP_METHOD(IWMPControls_, playItem, " pIWMPMedia", 63),
};
static constexpr tt::DispTable kWmpControlsTable = { kWmpControlsDisp, std::size(kWmpControlsDisp) };

static constexpr tt::DispMember kWmpSettingsDisp[] = {
    TT_DISP_PROP(IWMPSettings_, autoStart, 101),
    TT_DISP_PROP(IWMPSettings_, balance, 102),
    TT_DISP_PROP(IWMPSettings_, invokeURLs, 103),
    TT_DISP_PROP(IWMPSettings_, mute, 104),
    TT_DISP_PROP(IWMPSettings_, playCount, 105),
    wmp_disp_get_r8<IWMPSettings_, &IWMPSettings_::get_rate>("rate", 106),
    wmp_disp_put_r8<IWMPSettings_, &IWMPSettings_::put_rate>("rate", 106),
    TT_DISP_PROP(IWMPSettings_, volume, 107),
    TT_DISP_PROP(IWMPSettings_, baseURL, 108),
    TT_DISP_PROP(IWMPSettings_, defaultFrame, 109),
    TT_DISP_METHOD(IWMPSettings_, getMode, " bstrMode", 110),
    TT_DISP_METHOD(IWMPSettings_, setMode, " bstrMode varfMode", 111),
    TT_DISP_PROP(IWMPSettings_, enableErrorDialogs, 112),
    tt::disp_get<&IWMPSettings_::get_isAvailable>("isAvailable bstrItem", 113),
};
static constexpr tt::DispTable kWmpSettingsTable = { kWmpSettingsDisp, std::size(kWmpSettingsDisp) };

static constexpr tt::DispMember kWmpNetworkDisp[] = {
    TT_DISP_GET(IWMPNetwork_, bandWidth, 801),
    TT_DISP_GET(IWMPNetwork_, recoveredPackets, 802),
    TT_DISP_GET(IWMPNetwork_, sourceProtocol, 803),
    TT_DISP_GET(IWMPNetwork_, receivedPackets, 804),
    TT_DISP_GET(IWMPNetwork_, lostPackets, 805),
    TT_DISP_GET(IWMPNetwork_, receptionQuality, 806),
    TT_DISP_GET(IWMPNetwork_, bufferingCount, 807),
    TT_DISP_GET(IWMPNetwork_, bufferingProgress, 808),
    TT_DISP_PROP(IWMPNetwork_, bufferingTime, 809),
    TT_DISP_GET(IWMPNetwork_, frameRate, 810),
    TT_DISP_GET(IWMPNetwork_, maxBitRate, 811),
    TT_DISP_GET(IWMPNetwork_, bitRate, 812),
    TT_DISP_METHOD(IWMPNetwork_, getProxySettings, " bstrProtocol", 813),
    TT_DISP_METHOD(IWMPNetwork_, setProxySettings, " bstrProtocol lProxySetting", 814),
    TT_DISP_METHOD(IWMPNetwork_, getProxyName, " bstrProtocol", 815),
    TT_DISP_METHOD(IWMPNetwork_, setProxyName, " bstrProtocol pbstrProxyName", 816),
    TT_DISP_METHOD(IWMPNetwork_, getProxyPort, " bstrProtocol", 817),
    TT_DISP_METHOD(IWMPNetwork_, setProxyPort, " bstrProtocol lProxyPort", 818),
    TT_DISP_METHOD(IWMPNetwork_, getProxyExceptionList, " bstrProtocol", 819),
    TT_DISP_METHOD(IWMPNetwork_, setProxyExceptionList, " bstrProtocol pbstrExceptionList", 820),
    TT_DISP_METHOD(IWMPNetwork_, getProxyBypassForLocal, " bstrProtocol", 821),
    TT_DISP_METHOD(IWMPNetwork_, setProxyBypassForLocal, " bstrProtocol fBypassForLocal", 822),
    TT_DISP_PROP(IWMPNetwork_, maxBandwidth, 823),
    TT_DISP_GET(IWMPNetwork_, downloadProgress, 824),
    TT_DISP_GET(IWMPNetwork_, encodedFrameRate, 825),
    TT_DISP_GET(IWMPNetwork_, framesSkipped, 826),
};
static constexpr tt::DispTable kWmpNetworkTable = { kWmpNetworkDisp, std::size(kWmpNetworkDisp) };

static constexpr tt::DispMember kWmpCoreDisp[] = {
    TT_DISP_PROP(IWMPCore_, URL, 1),
    TT_DISP_GET(IWMPCore_, openState, 2),
    TT_DISP_METHOD(IWMPCore_, close, "", 3),
    TT_DISP_GET(IWMPCore_, controls, 4),
    TT_DISP_GET(IWMPCore_, settings, 5),
    TT_DISP_PROP(IWMPCore_, currentMedia, 6),
    TT_DISP_GET(IWMPCore_, network, 7),
    TT_DISP_GET(IWMPCore_, mediaCollection, 8),
    TT_DISP_GET(IWMPCore_, playlistCollection, 9),
    TT_DISP_GET(IWMPCore_, playState, 10),
    TT_DISP_GET(IWMPCore_, versionInfo, 11),
    TT_DISP_METHOD(IWMPCore_, launchURL, " bstrURL", 12),
    TT_DISP_PROP(IWMPCore_, currentPlaylist, 13),
    TT_DISP_GET(IWMPCore_, cdromCollection, 14),
    TT_DISP_GET(IWMPCore_, closedCaption, 15),
    TT_DISP_GET(IWMPCore_, isOnline, 16),
    TT_DISP_GET(IWMPCore_, Error, 17),
    TT_DISP_GET(IWMPCore_, status, 18),
};
static constexpr tt::DispTable kWmpCoreTable = { kWmpCoreDisp, std::size(kWmpCoreDisp) };

static constexpr tt::DispMember kWmpCore2Disp[] = {
    TT_DISP_GET(IWMPCore2_, dvd, 40),
};
static constexpr tt::DispTable kWmpCore2Table = { kWmpCore2Disp, std::size(kWmpCore2Disp), &kWmpCoreTable };

static constexpr tt::DispMember kWmpCore3Disp[] = {
    TT_DISP_METHOD(IWMPCore3_, newPlaylist, " bstrName bstrURL", 41),
    TT_DISP_METHOD(IWMPCore3_, newMedia, " bstrURL", 42),
};
static constexpr tt::DispTable kWmpCore3Table = { kWmpCore3Disp, std::size(kWmpCore3Disp), &kWmpCore2Table };

static constexpr tt::DispMember kWmpPlayer4Disp[] = {
    TT_DISP_PROP(IWMPPlayer4_, enabled, 19),
    TT_DISP_PROP(IWMPPlayer4_, fullScreen, 21),
    TT_DISP_PROP(IWMPPlayer4_, enableContextMenu, 22),
    TT_DISP_PROP(IWMPPlayer4_, uiMode, 23),
    TT_DISP_PROP(IWMPPlayer4_, stretchToFit, 24),
    TT_DISP_PROP(IWMPPlayer4_, windowlessVideo, 25),
    TT_DISP_GET(IWMPPlayer4_, isRemote, 26),
    TT_DISP_GET(IWMPPlayer4_, playerApplication, 27),
    TT_DISP_METHOD(IWMPPlayer4_, openPlayer, " bstrURL", 28),
};
static constexpr tt::DispTable kWmpPlayer4Table = { kWmpPlayer4Disp, std::size(kWmpPlayer4Disp), &kWmpCore3Table };

static constexpr tt::DispMember kWmpPlayer1Disp[] = {
    TT_DISP_PROP(IWMPPlayer_, enabled, 19),
    TT_DISP_PROP(IWMPPlayer_, fullScreen, 21),
    TT_DISP_PROP(IWMPPlayer_, enableContextMenu, 22),
    TT_DISP_PROP(IWMPPlayer_, uiMode, 23),
};
static constexpr tt::DispTable kWmpPlayer1Table = { kWmpPlayer1Disp, std::size(kWmpPlayer1Disp), &kWmpCoreTable };

class WmpMediaImpl final : public tt::Com<WmpMediaImpl, IWMPMedia_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string url_;
    std::u16string name_;
    std::map<std::u16string, std::u16string> attrs_;

    WmpMediaImpl(std::u16string url, std::u16string name)
        : url_(std::move(url)), name_(std::move(name)) {}
    explicit WmpMediaImpl(std::u16string url)
        : url_(std::move(url)), name_(wmp_default_media_name(url_)) {}
    ~WmpMediaImpl() { pthread_mutex_destroy(&lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPMedia_) {
            AddRef(); *out = static_cast<IWMPMedia_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPMedia_, kWmpMediaTable)

    HRESULT WINAPI get_isIdentical(IWMPMedia_ *other, VARIANT_BOOL *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(*pv))) return E_POINTER;
        if (!other) { *pv = VARIANT_FALSE; return S_OK; }
        *pv = (other == static_cast<IWMPMedia_ *>(this)) ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_sourceURL(BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string u = url_;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(u);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_name(BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string n = name_;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(n);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_name(BSTR pb) override
    {
        if (!pb) return E_POINTER;
        std::u16string n;
        if (!safe_read_wstr(pb, 4096, &n)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        name_ = std::move(n);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_imageSourceWidth(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_imageSourceHeight(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_markerCount(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getMarkerTime(LONG, double *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0.0; return S_OK; }
    HRESULT WINAPI getMarkerName(LONG, BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_duration(double *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string u = url_;
        pthread_mutex_unlock(&lock_);
        *p = wmp_probe_mp3_duration(u);
        return S_OK;
    }
    HRESULT WINAPI get_durationString(BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16(u"00:00"); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_attributeCount(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        LONG n;
        { tt::ScopedLock l(lock_); n = (LONG)attrs_.size(); }
        return tt_poke(p, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI getAttributeName(LONG idx, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        *pb = nullptr;
        if (idx < 0) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        if ((size_t)idx >= attrs_.size()) { pthread_mutex_unlock(&lock_); return E_INVALIDARG; }
        auto it = attrs_.begin();
        std::advance(it, idx);
        std::u16string k = it->first;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(k);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI getItemInfo(BSTR k, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        std::u16string key;
        if (k && !safe_read_wstr(k, 1024, &key)) return E_POINTER;
        std::u16string val;
        pthread_mutex_lock(&lock_);
        auto it = attrs_.find(key);
        if (it != attrs_.end()) val = it->second;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(val);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI setItemInfo(BSTR k, BSTR v) override
    {
        if (!k) return E_POINTER;
        std::u16string key, val;
        if (!safe_read_wstr(k, 1024, &key)) return E_POINTER;
        if (v && !safe_read_wstr(v, 4096, &val)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        attrs_[std::move(key)] = std::move(val);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI getItemInfoByAtom(LONG, BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI isMemberOf(IWMPPlaylist_ *, VARIANT_BOOL *pv) override { if (!pv || !tt_mem_writable(pv, sizeof(*pv))) return E_POINTER; *pv = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI isReadOnlyItem(BSTR, VARIANT_BOOL *pv) override { if (!pv || !tt_mem_writable(pv, sizeof(*pv))) return E_POINTER; *pv = VARIANT_FALSE; return S_OK; }
};

class WmpPlaylistImpl final : public tt::Com<WmpPlaylistImpl, IWMPPlaylist_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string name_;
    std::vector<std::shared_ptr<IWMPMedia_>> items_;
    std::map<std::u16string, std::u16string> attrs_;

    explicit WmpPlaylistImpl(std::u16string name = u"Playlist1") : name_(std::move(name)) {}
    ~WmpPlaylistImpl()
    {
        items_.clear();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPPlaylist_) {
            AddRef(); *out = static_cast<IWMPPlaylist_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPPlaylist_, kWmpPlaylistTable)

    HRESULT WINAPI get_count(LONG *pl) override
    {
        if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER;
        LONG n;
        { tt::ScopedLock l(lock_); n = (LONG)items_.size(); }
        return tt_poke(pl, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_name(BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string n = name_;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(n);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_name(BSTR pb) override
    {
        std::u16string n;
        if (pb && !safe_read_wstr(pb, 4096, &n)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        name_ = std::move(n);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_attributeCount(LONG *pl) override
    {
        if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER;
        LONG n;
        { tt::ScopedLock l(lock_); n = (LONG)attrs_.size(); }
        return tt_poke(pl, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_attributeName(LONG idx, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        *pb = nullptr;
        if (idx < 0) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        if ((size_t)idx >= attrs_.size()) { pthread_mutex_unlock(&lock_); return E_INVALIDARG; }
        auto it = attrs_.begin();
        std::advance(it, idx);
        std::u16string k = it->first;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(k);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_item(LONG idx, IWMPMedia_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (idx < 0) return E_INVALIDARG;
        std::shared_ptr<IWMPMedia_> m;
        pthread_mutex_lock(&lock_);
        if ((size_t)idx < items_.size()) m = items_[(size_t)idx];
        pthread_mutex_unlock(&lock_);
        if (!m) return E_INVALIDARG;
        m->AddRef();
        *pp = m.get();
        return S_OK;
    }
    HRESULT WINAPI getItemInfo(BSTR k, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        std::u16string key, val;
        if (k && !safe_read_wstr(k, 1024, &key)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        auto it = attrs_.find(key);
        if (it != attrs_.end()) val = it->second;
        pthread_mutex_unlock(&lock_);
        *pb = alloc_bstr_u16(val);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI setItemInfo(BSTR k, BSTR v) override
    {
        if (!k) return E_POINTER;
        std::u16string key, val;
        if (!safe_read_wstr(k, 1024, &key)) return E_POINTER;
        if (v && !safe_read_wstr(v, 4096, &val)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        attrs_[std::move(key)] = std::move(val);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_isIdentical(IWMPPlaylist_ *other, VARIANT_BOOL *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(*pv))) return E_POINTER;
        *pv = (other == static_cast<IWMPPlaylist_ *>(this)) ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI clear() override
    {
        std::vector<std::shared_ptr<IWMPMedia_>> old;
        pthread_mutex_lock(&lock_);
        old.swap(items_);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI insertItem(LONG idx, IWMPMedia_ *m) override
    {
        if (!m || !tt_probe_com_iface(m, 3, true)) return E_POINTER;
        if (idx < 0) return E_INVALIDARG;
        auto sp = make_com_shared(m);
        pthread_mutex_lock(&lock_);
        size_t pos = std::min<size_t>((size_t)idx, items_.size());
        items_.insert(items_.begin() + (ptrdiff_t)pos, std::move(sp));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI appendItem(IWMPMedia_ *m) override
    {
        if (!m || !tt_probe_com_iface(m, 3, true)) return E_POINTER;
        auto sp = make_com_shared(m);
        pthread_mutex_lock(&lock_);
        items_.push_back(std::move(sp));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI removeItem(IWMPMedia_ *m) override
    {
        if (!m) return E_POINTER;
        std::shared_ptr<IWMPMedia_> removed;
        pthread_mutex_lock(&lock_);
        for (auto it = items_.begin(); it != items_.end(); ++it) {
            if (it->get() == m) { removed = std::move(*it); items_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI moveItem(LONG old_i, LONG new_i) override
    {
        pthread_mutex_lock(&lock_);
        if (old_i < 0 || new_i < 0 || (size_t)old_i >= items_.size() || (size_t)new_i >= items_.size()) {
            pthread_mutex_unlock(&lock_);
            return E_INVALIDARG;
        }
        auto elem = std::move(items_[(size_t)old_i]);
        items_.erase(items_.begin() + old_i);
        items_.insert(items_.begin() + new_i, std::move(elem));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
};

class WmpTypeComp final : public tt::Com<WmpTypeComp, ITypeComp> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        static const GUID kIID_ITypeComp = { 0x00020403, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown || g == kIID_ITypeComp) {
            AddRef(); *out = static_cast<ITypeComp *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Bind(WCHAR *, ULONG, WORD, ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override
    {
        bool ok_ti = ppTInfo && tt_mem_writable(ppTInfo, sizeof(*ppTInfo));
        bool ok_dk = pDescKind && tt_mem_writable(pDescKind, sizeof(*pDescKind));
        bool ok_bp = pBindPtr && tt_mem_writable(pBindPtr, sizeof(*pBindPtr));
        if (ok_ti) *ppTInfo = nullptr;
        if (ok_dk) *pDescKind = 0 /* DESCKIND_NONE */;
        if (ok_bp) memset(pBindPtr, 0, sizeof(*pBindPtr));
        if (!ok_ti || !ok_dk || !ok_bp) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BindType(WCHAR *, ULONG, ITypeInfo **ppTInfo, ITypeComp **ppTComp) override
    {
        bool ok_ti = ppTInfo && tt_mem_writable(ppTInfo, sizeof(*ppTInfo));
        bool ok_tc = ppTComp && tt_mem_writable(ppTComp, sizeof(*ppTComp));
        if (ok_ti) *ppTInfo = nullptr;
        if (ok_tc) *ppTComp = nullptr;
        if (!ok_ti || !ok_tc) return E_POINTER;
        return S_OK;
    }
};

class WmpTypeInfoImpl final : public tt::Com<WmpTypeInfoImpl, ITypeInfo> {
    GUID clsid_;
public:
    explicit WmpTypeInfoImpl(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ITypeInfo_) {
            AddRef(); *out = static_cast<ITypeInfo *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = clsid_;
        ta->typekind = 5; /* TKIND_COCLASS */
        *pp = ta;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = new (std::nothrow) WmpTypeComp();
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */; }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *pc) override { if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER; *pc = 0; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cNames, MEMBERID *ids) override
    {
        if (!names || !ids) return E_POINTER;
        if (cNames == 0) return E_INVALIDARG;
        if (cNames > SIZE_MAX / sizeof(*ids) || !tt_mem_writable(ids, (size_t)cNames * sizeof(*ids))) return E_POINTER;
        for (UINT i = 0; i < cNames; ++i) ids[i] = -1;
        return (HRESULT)0x80020006u /* DISP_E_UNKNOWNNAME */;
    }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */; }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *name, BSTR *doc, DWORD *help_ctx, BSTR *help_file) override
    {
        if (name && !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        if (doc && !tt_mem_writable(doc, sizeof(*doc))) return E_POINTER;
        if (help_ctx && !tt_mem_writable(help_ctx, sizeof(*help_ctx))) return E_POINTER;
        if (help_file && !tt_mem_writable(help_file, sizeof(*help_file))) return E_POINTER;
        if (name) *name = nullptr;
        if (doc) *doc = nullptr;
        if (help_ctx) *help_ctx = 0;
        if (help_file) *help_file = nullptr;
        if (memid != -1) return (HRESULT)0x8002802Bu;
        if (name) {
            *name = alloc_bstr_u16(u"WindowsMediaPlayer");
            if (!*name) return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *dll, BSTR *nm, WORD *ord) override
    {
        if (dll && tt_mem_writable(dll, sizeof(*dll))) *dll = nullptr;
        if (nm && tt_mem_writable(nm, sizeof(*nm))) *nm = nullptr;
        if (ord && tt_mem_writable(ord, sizeof(*ord))) *ord = 0;
        return (HRESULT)0x800288BDu /* TYPE_E_BADMODULEKIND */;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        *pb = nullptr;
        return memid == -1 ? S_OK : (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **pp, UINT *idx) override
    {
        if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr;
        if (idx && tt_mem_writable(idx, sizeof(*idx))) *idx = 0;
        return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *ta) override { if (ta) tt_heap_free(ta); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *) override {}
    void WINAPI ReleaseVarDesc(VARDESC *) override {}
};

struct CONNECTDATA_wmp { tt::IUnknown *pUnk; DWORD dwCookie; };
struct IEnumConnections_wmp : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cConnections, CONNECTDATA_wmp *rgcd, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cConnections) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumConnections_wmp **ppEnum) = 0;
};
struct IEnumConnectionPoints_wmp : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cConnections, IConnectionPoint_wmp **ppCP, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cConnections) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumConnectionPoints_wmp **ppEnum) = 0;
};
TT_GUID(IID_IEnumConnections_wmp,      0xb196b287, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IEnumConnectionPoints_wmp, 0xb196b285, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);

class WmpEnumConnectionsImpl final : public tt::Com<WmpEnumConnectionsImpl, IEnumConnections_wmp> {
    std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> items_;
    size_t pos_ = 0;
public:
    WmpEnumConnectionsImpl(std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IEnumConnections_wmp) { AddRef(); *out = static_cast<IEnumConnections_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, CONNECTDATA_wmp *out, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        if (got) *got = 0;
        if (!out) return E_POINTER;
        if (n > 1 && !got) return E_POINTER;
        if (n > 0 && (n > SIZE_MAX / sizeof(*out) || !tt_mem_writable(out, (size_t)n * sizeof(*out)))) return E_POINTER;
        ULONG k = 0;
        while (k < n && pos_ < items_.size()) {
            out[k].dwCookie = items_[pos_].first;
            out[k].pUnk = items_[pos_].second.get();
            if (out[k].pUnk) tt::com_addref_safe(out[k].pUnk);
            ++pos_; ++k;
        }
        if (got) *got = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (n > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumConnections_wmp **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = new (std::nothrow) WmpEnumConnectionsImpl(items_, pos_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

class WmpEnumConnectionPointsImpl final : public tt::Com<WmpEnumConnectionPointsImpl, IEnumConnectionPoints_wmp> {
    std::vector<IConnectionPoint_wmp *> cps_;
    size_t pos_ = 0;
public:
    WmpEnumConnectionPointsImpl(std::vector<IConnectionPoint_wmp *> cps, size_t pos = 0) : cps_(std::move(cps)), pos_(pos)
    {
        for (auto *cp : cps_) if (cp) cp->AddRef();
    }
    ~WmpEnumConnectionPointsImpl() { for (auto *cp : cps_) if (cp) cp->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IEnumConnectionPoints_wmp) { AddRef(); *out = static_cast<IEnumConnectionPoints_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, IConnectionPoint_wmp **out, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        if (got) *got = 0;
        if (!out) return E_POINTER;
        if (n > 1 && !got) return E_POINTER;
        if (n > 0 && (n > SIZE_MAX / sizeof(*out) || !tt_mem_writable(out, (size_t)n * sizeof(*out)))) return E_POINTER;
        ULONG k = 0;
        while (k < n && pos_ < cps_.size()) {
            out[k] = cps_[pos_++];
            if (out[k]) out[k]->AddRef();
            ++k;
        }
        if (got) *got = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (n > cps_.size() - pos_) { pos_ = cps_.size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumConnectionPoints_wmp **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = new (std::nothrow) WmpEnumConnectionPointsImpl(cps_, pos_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

class WindowsMediaPlayerImpl;

/* one per event interface, part of the player (its references are the player's): FindConnectionPoint hands out the
 * same one each time, so a sink advised through one stays advised after it is released (M5) */
class WmpConnectionPoint final : public IConnectionPoint_wmp {
public:
    WindowsMediaPlayerImpl *owner_;
    GUID iid_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_cookie_ = 1;
    std::map<DWORD, std::shared_ptr<tt::IUnknown>> sinks_;

    WmpConnectionPoint(WindowsMediaPlayerImpl *o, const GUID &iid);
    ~WmpConnectionPoint();
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IConnectionPoint_) {
            AddRef(); *out = static_cast<IConnectionPoint_wmp *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
    {
        if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
        *pIID = iid_;
        return S_OK;
    }
    HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_wmp **ppCPC) override;
    HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) override
    {
        if (!pUnkSink || !tt_probe_com_iface(pUnkSink, 3, true)) return E_POINTER;
        if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(*pdwCookie))) return E_POINTER;
        *pdwCookie = 0;
        tt::IUnknown *sink = nullptr;   /* L9: sink must support iid_ (or IDispatch for _WMPOCXEvents dispinterface) */
        HRESULT qhr;
        { tt::AppCall app; qhr = pUnkSink->QueryInterface(iid_, (void **)&sink); }
        if (qhr < 0 || !sink) {
            if (!(iid_ == IID__WMPOCXEvents_)) return CONNECT_E_CANNOTCONNECT_;
            { tt::AppCall app; qhr = pUnkSink->QueryInterface(IID_IDispatch_, (void **)&sink); }
            if (qhr < 0 || !sink) return CONNECT_E_CANNOTCONNECT_;
        }
        if (!tt_probe_com_iface(sink, 3, true)) return CONNECT_E_CANNOTCONNECT_;
        auto sp = make_com_shared(sink, false);
        pthread_mutex_lock(&lock_);
        if (!next_cookie_) next_cookie_ = 1;   /* 0 is no cookie */
        DWORD cookie = next_cookie_++;
        sinks_[cookie] = std::move(sp);
        pthread_mutex_unlock(&lock_);
        *pdwCookie = cookie;
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD dwCookie) override
    {
        std::shared_ptr<tt::IUnknown> removed;
        pthread_mutex_lock(&lock_);
        auto it = sinks_.find(dwCookie);
        if (it == sinks_.end()) {
            pthread_mutex_unlock(&lock_);
            return CONNECT_E_NOCONNECTION_;
        }
        removed = std::move(it->second);
        sinks_.erase(it);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI EnumConnections(void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> snap;
        pthread_mutex_lock(&lock_);
        snap.reserve(sinks_.size());
        for (const auto &kv : sinks_) snap.emplace_back(kv.first, kv.second);
        pthread_mutex_unlock(&lock_);
        auto *e = new (std::nothrow) WmpEnumConnectionsImpl(std::move(snap), 0);
        if (!e) return E_OUTOFMEMORY;
        *pp = static_cast<IEnumConnections_wmp *>(e);
        return S_OK;
    }
};

class WmpControlsImpl final : public tt::Com<WmpControlsImpl, IWMPControls_> {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpControlsImpl(WindowsMediaPlayerImpl *o);
    ~WmpControlsImpl();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPControls_) {
            AddRef(); *out = static_cast<IWMPControls_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPControls_, kWmpControlsTable)

    HRESULT WINAPI get_isAvailable(BSTR, VARIANT_BOOL *p) override;
    HRESULT WINAPI play() override;
    HRESULT WINAPI stop() override;
    HRESULT WINAPI pause() override;
    HRESULT WINAPI fastForward() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI fastReverse() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI get_currentPosition(double *p) override;
    HRESULT WINAPI put_currentPosition(double) override;
    HRESULT WINAPI get_currentPositionString(BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16(u"00:00"); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI next() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI previous() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI get_currentItem(IWMPMedia_ **pp) override;
    HRESULT WINAPI put_currentItem(IWMPMedia_ *p) override;
    HRESULT WINAPI get_currentMarker(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI put_currentMarker(LONG) override { return S_OK; }
    HRESULT WINAPI playItem(IWMPMedia_ *p) override { return put_currentItem(p); }
};

class WmpNetworkImpl final : public tt::Com<WmpNetworkImpl, IWMPNetwork_> {
public:
    WindowsMediaPlayerImpl *owner_;
    LONG buffering_time_ = 5000;
    LONG max_bw_ = 0;
    explicit WmpNetworkImpl(WindowsMediaPlayerImpl *o);
    ~WmpNetworkImpl();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPNetwork_) {
            AddRef(); *out = static_cast<IWMPNetwork_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPNetwork_, kWmpNetworkTable)

    HRESULT WINAPI get_bandWidth(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_recoveredPackets(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_sourceProtocol(BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_receivedPackets(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_lostPackets(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_receptionQuality(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 100; return S_OK; }
    HRESULT WINAPI get_bufferingCount(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_bufferingProgress(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 100; return S_OK; }
    HRESULT WINAPI get_bufferingTime(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = __atomic_load_n(&buffering_time_, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI put_bufferingTime(LONG v) override { __atomic_store_n(&buffering_time_, v, __ATOMIC_RELAXED); return S_OK; }   /* M10 */
    HRESULT WINAPI get_frameRate(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_maxBitRate(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_bitRate(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getProxySettings(BSTR, LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI setProxySettings(BSTR, LONG) override { return S_OK; }
    HRESULT WINAPI getProxyName(BSTR, BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI setProxyName(BSTR, BSTR) override { return S_OK; }
    HRESULT WINAPI getProxyPort(BSTR, LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI setProxyPort(BSTR, LONG) override { return S_OK; }
    HRESULT WINAPI getProxyExceptionList(BSTR, BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI setProxyExceptionList(BSTR, BSTR) override { return S_OK; }
    HRESULT WINAPI getProxyBypassForLocal(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI setProxyBypassForLocal(BSTR, VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI get_maxBandwidth(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = __atomic_load_n(&max_bw_, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI put_maxBandwidth(LONG v) override { __atomic_store_n(&max_bw_, v, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI get_downloadProgress(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 100; return S_OK; }
    HRESULT WINAPI get_encodedFrameRate(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_framesSkipped(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
};

class WmpSettingsTearOff final : public IWMPSettings_ {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpSettingsTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    WMP_DISPATCH_BY_NAME(IWMPSettings_, kWmpSettingsTable)
    HRESULT WINAPI get_isAvailable(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_autoStart(VARIANT_BOOL *p) override;
    HRESULT WINAPI put_autoStart(VARIANT_BOOL v) override;
    HRESULT WINAPI get_baseURL(BSTR *pb) override;
    HRESULT WINAPI put_baseURL(BSTR pb) override;
    HRESULT WINAPI get_defaultFrame(BSTR *pb) override;
    HRESULT WINAPI put_defaultFrame(BSTR pb) override;
    HRESULT WINAPI get_invokeURLs(VARIANT_BOOL *p) override;
    HRESULT WINAPI put_invokeURLs(VARIANT_BOOL v) override;
    HRESULT WINAPI get_mute(VARIANT_BOOL *p) override;
    HRESULT WINAPI put_mute(VARIANT_BOOL v) override;
    HRESULT WINAPI get_playCount(LONG *p) override;
    HRESULT WINAPI put_playCount(LONG v) override;
    HRESULT WINAPI get_rate(double *p) override;
    HRESULT WINAPI put_rate(double v) override;
    HRESULT WINAPI get_balance(LONG *p) override;
    HRESULT WINAPI put_balance(LONG v) override;
    HRESULT WINAPI get_volume(LONG *p) override;
    HRESULT WINAPI put_volume(LONG v) override;
    HRESULT WINAPI getMode(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI setMode(BSTR, VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI get_enableErrorDialogs(VARIANT_BOOL *p) override;
    HRESULT WINAPI put_enableErrorDialogs(VARIANT_BOOL v) override;
};

class WmpProvideClassInfoTearOff final : public IProvideClassInfo2_wmp {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpProvideClassInfoTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) override
    {
        if (!ppTI || !tt_mem_writable(ppTI, sizeof(*ppTI))) return E_POINTER;
        auto *ti = new (std::nothrow) WmpTypeInfoImpl(CLSID_WindowsMediaPlayer);
        if (!ti) { *ppTI = nullptr; return E_OUTOFMEMORY; }
        *ppTI = ti;
        return S_OK;
    }
    HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) override
    {
        if (!pGUID || !tt_mem_writable(pGUID, sizeof(GUID))) return E_POINTER;
        if (dwGuidKind != 1 /* GUIDKIND_DEFAULT_SOURCE_DISP_IID */) return E_INVALIDARG;
        *pGUID = IID__WMPOCXEvents_;
        return S_OK;
    }
};

class WmpConnPointContainerTearOff final : public IConnectionPointContainer_wmp {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpConnPointContainerTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnumConnectionPoints(void **pp) override;
    HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_wmp **ppCP) override;
};

class WmpInPlaceTearOff final : public IOleInPlaceObjectWindowless_wmp {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpInPlaceTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetWindow(HWND *phwnd) override;
    HRESULT WINAPI ContextSensitiveHelp(BOOL f) override;
    HRESULT WINAPI InPlaceDeactivate() override;
    HRESULT WINAPI UIDeactivate() override { return S_OK; }
    HRESULT WINAPI SetObjectRects(const RECT *lprcPosRect, const RECT *lprcClipRect) override;
    HRESULT WINAPI ReactivateAndUndo() override { return (HRESULT)0x800401A0u /* INPLACE_E_NOTUNDOABLE */; }
    HRESULT WINAPI OnWindowMessage(UINT, WPARAM, LPARAM, LRESULT *) override { return S_FALSE; }
    HRESULT WINAPI GetDropTarget(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
};

class WmpPlayer1TearOff final : public IWMPPlayer_ {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpPlayer1TearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    WMP_DISPATCH_BY_NAME(IWMPPlayer_, kWmpPlayer1Table)
    HRESULT WINAPI close() override;
    HRESULT WINAPI get_URL(BSTR *pbstrURL) override;
    HRESULT WINAPI put_URL(BSTR pbstrURL) override;
    HRESULT WINAPI get_openState(LONG *pwmpos) override;
    HRESULT WINAPI get_playState(LONG *pwmpps) override;
    HRESULT WINAPI get_controls(IDispatch **ppControl) override;
    HRESULT WINAPI get_settings(IDispatch **ppSettings) override;
    HRESULT WINAPI get_currentMedia(IDispatch **ppMedia) override;
    HRESULT WINAPI put_currentMedia(IDispatch *ppMedia) override;
    HRESULT WINAPI get_mediaCollection(IDispatch **ppMediaCollection) override;
    HRESULT WINAPI get_playlistCollection(IDispatch **ppPlaylistCollection) override;
    HRESULT WINAPI get_versionInfo(BSTR *pbstrVersionInfo) override;
    HRESULT WINAPI launchURL(BSTR bstrURL) override;
    HRESULT WINAPI get_network(IDispatch **ppQNI) override;
    HRESULT WINAPI get_currentPlaylist(IDispatch **ppPL) override;
    HRESULT WINAPI put_currentPlaylist(IDispatch *ppPL) override;
    HRESULT WINAPI get_cdromCollection(IDispatch **ppCdromCollection) override;
    HRESULT WINAPI get_closedCaption(IDispatch **ppClosedCaption) override;
    HRESULT WINAPI get_isOnline(VARIANT_BOOL *pfOnline) override;
    HRESULT WINAPI get_Error(IDispatch **ppError) override;
    HRESULT WINAPI get_status(BSTR *pbstrStatus) override;
    HRESULT WINAPI get_enabled(VARIANT_BOOL *pbEnabled) override;
    HRESULT WINAPI put_enabled(VARIANT_BOOL pbEnabled) override;
    HRESULT WINAPI get_fullScreen(VARIANT_BOOL *pbFullScreen) override;
    HRESULT WINAPI put_fullScreen(VARIANT_BOOL pbFullScreen) override;
    HRESULT WINAPI get_enableContextMenu(VARIANT_BOOL *pbEnableContextMenu) override;
    HRESULT WINAPI put_enableContextMenu(VARIANT_BOOL pbEnableContextMenu) override;
    HRESULT WINAPI put_uiMode(BSTR pbstrMode) override;
    HRESULT WINAPI get_uiMode(BSTR *pbstrMode) override;
};

class WmpOleObjectTearOff final : public IOleObject_ {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpOleObjectTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetClientSite(tt::IUnknown *site) override;
    HRESULT WINAPI GetClientSite(tt::IUnknown **site) override;
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override;
    HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) override;
    HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **o) override;
    HRESULT WINAPI InitFromData(void *pDataObject, BOOL, DWORD) override { return pDataObject ? (HRESULT)0x80040064u /* DV_E_FORMATETC */ : S_FALSE; }
    HRESULT WINAPI GetClipboardData(DWORD, void **o) override { if (o && tt_mem_writable(o, sizeof(*o))) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI DoVerb(LONG verb, void *msg, void *site, LONG idx, HWND parent, const void *pos) override;
    HRESULT WINAPI EnumVerbs(void **o) override;
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI IsUpToDate() override { return S_OK; }
    HRESULT WINAPI GetUserClassID(GUID *g) override
    {
        if (!g || !tt_mem_writable(g, sizeof(GUID))) return E_POINTER;
        *g = CLSID_WindowsMediaPlayer;
        return S_OK;
    }
    HRESULT WINAPI GetUserType(DWORD, WCHAR **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER;
        *o = co_dup_u16(u"Windows Media Player");
        return *o ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI SetExtent(DWORD dwDrawAspect, void *psizel) override;
    HRESULT WINAPI GetExtent(DWORD dwDrawAspect, void *psizel) override;
    HRESULT WINAPI Advise(void *pAdvSink, DWORD *c) override;
    HRESULT WINAPI Unadvise(DWORD dwConnection) override;
    HRESULT WINAPI EnumAdvise(void **o) override;
    HRESULT WINAPI GetMiscStatus(DWORD, DWORD *st) override
    {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        *st = 0x20191; /* RECOMPOSEONRESIZE | CANTLINKINSIDE | INSIDEOUT | ACTIVATEWHENVISIBLE | SETCLIENTSITEFIRST */
        return S_OK;
    }
    HRESULT WINAPI SetColorScheme(void *) override { return S_OK; }
};

class WmpPersistTearOff final : public IPersistStreamInit_wmp {
public:
    WindowsMediaPlayerImpl *owner_;
    explicit WmpPersistTearOff(WindowsMediaPlayerImpl *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *g) override
    {
        if (!g || !tt_mem_writable(g, sizeof(GUID))) return E_POINTER;
        *g = CLSID_WindowsMediaPlayer;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *) override { return S_OK; }
    HRESULT WINAPI Save(void *, BOOL) override { return S_OK; }
    HRESULT WINAPI GetSizeMax(uint64_t *pcb) override
    {
        if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER;
        *pcb = 0;
        return S_OK;
    }
    HRESULT WINAPI InitNew() override;
};

static void wmp_default_extent(SIZE *sz)
{
    typedef HDC (WINAPI *getdc_t)(HWND);
    typedef int (WINAPI *reldc_t)(HWND, HDC);
    typedef int (WINAPI *gdc_t)(HDC, int);
    auto fn_getdc = (getdc_t)tt_builtin_lookup("user32", "GetDC");
    auto fn_reldc = (reldc_t)tt_builtin_lookup("user32", "ReleaseDC");
    auto fn_gdc = (gdc_t)tt_builtin_lookup("gdi32", "GetDeviceCaps");
    int dx = 96, dy = 96;
    if (fn_getdc && fn_reldc && fn_gdc) {
        HDC hdc = fn_getdc(nullptr);
        if (hdc) {
            int x = fn_gdc(hdc, 88 /* LOGPIXELSX */);
            int y = fn_gdc(hdc, 90 /* LOGPIXELSY */);
            if (x > 0) dx = x;
            if (y > 0) dy = y;
            fn_reldc(nullptr, hdc);
        }
    }
    sz->cx = (LONG)((192LL * 2540LL + dx / 2) / dx);
    sz->cy = (LONG)((192LL * 2540LL + dy / 2) / dy);
}

static inline int clamp_rect_dim(LONG a, LONG b)
{
    int64_t d = (int64_t)b - (int64_t)a;
    if (d <= 0) return 0;
    return d > 0x7FFFFFFF ? 0x7FFFFFFF : (int)d;
}

static HWND wmp_create_host_window(HWND parent, const RECT &rc)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef WORD (WINAPI *reg_t)(const void *);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    auto fn_dwp = (dwp_t)tt_builtin_lookup("user32", "DefWindowProcW");
    auto fn_reg = (reg_t)tt_builtin_lookup("user32", "RegisterClassW");
    auto fn_cw = (cw_t)tt_builtin_lookup("user32", "CreateWindowExW");
    if (!fn_dwp || !fn_reg || !fn_cw) return nullptr;
    static const WCHAR k_cls[] = { 'A','T','L',':','W','M','P','H','o','s','t',0 };
    struct WNDCLASSW_ {
        UINT style; void *lpfnWndProc; int cbClsExtra; int cbWndExtra;
        HINSTANCE hInstance; HANDLE hIcon; HANDLE hCursor; HANDLE hbrBackground;
        const WCHAR *lpszMenuName; const WCHAR *lpszClassName;
    } wc{};
    wc.lpfnWndProc = (void *)fn_dwp;
    wc.lpszClassName = k_cls;
    fn_reg(&wc);
    int w = clamp_rect_dim(rc.left, rc.right);
    int h = clamp_rect_dim(rc.top, rc.bottom);
    return fn_cw(0, k_cls, nullptr, 0x56000000u /* WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN */,
                 rc.left, rc.top, w, h, parent, nullptr, nullptr, nullptr);
}

class WindowsMediaPlayerImpl final : public tt::AggCom<WindowsMediaPlayerImpl, IWMPPlayer4_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string url_;
    std::u16string ui_mode_ = u"full";
    std::u16string base_url_;
    std::u16string default_frame_;
    std::u16string cur_media_url_;
    std::u16string cur_media_name_;
    bool has_cur_media_ = false;
    VARIANT_BOOL enabled_ = VARIANT_TRUE;
    VARIANT_BOOL fullscreen_ = VARIANT_FALSE;
    VARIANT_BOOL ctx_menu_ = VARIANT_TRUE;
    VARIANT_BOOL stretch_ = VARIANT_FALSE;
    VARIANT_BOOL windowless_ = VARIANT_FALSE;
    VARIANT_BOOL auto_start_ = VARIANT_TRUE;
    VARIANT_BOOL invoke_urls_ = VARIANT_TRUE;
    VARIANT_BOOL mute_ = VARIANT_FALSE;
    VARIANT_BOOL enable_err_dlgs_ = VARIANT_FALSE;
    LONG play_count_ = 1;
    double rate_ = 1.0;
    LONG balance_ = 0;
    LONG volume_ = 50;
    LONG open_state_ = 0; /* wmposUndefined */
    LONG play_state_ = 1; /* wmppsStopped */
    bool media_opened_ = false;
    double cur_pos_ = 0.0;
    SIZE extent_{};
    HWND hwnd_ = nullptr;
    bool in_place_active_ = false;
    bool help_mode_ = false;
    std::shared_ptr<tt::IUnknown> client_site_;
    std::shared_ptr<tt::IUnknown> moniker_;
    struct WmpAdviseEntry { DWORD cookie; std::shared_ptr<tt::IUnknown> sink; };
    std::vector<WmpAdviseEntry> advises_;
    DWORD next_advise_cookie_ = 1;
    std::shared_ptr<IWMPPlaylist_> cur_playlist_;   /* M6: the playlist and media objects themselves (identity, items) */
    std::shared_ptr<IWMPMedia_> cur_media_;         /* made on first get_currentMedia, dropped when the media changes */
    std::shared_ptr<IDispatch> media_col_, playlist_col_, cdrom_col_, closed_cap_, err_obj_, dvd_obj_, player_app_;
    WmpPlayer1TearOff wmp1_{ this };
    WmpOleObjectTearOff ole_{ this };
    WmpPersistTearOff persist_{ this };
    WmpSettingsTearOff settings_{ this };
    WmpProvideClassInfoTearOff pci_{ this };
    WmpConnPointContainerTearOff cpc_{ this };
    WmpInPlaceTearOff inplace_{ this };
    WmpConnectionPoint cps_[5] = { { this, IID__WMPOCXEvents_ }, { this, IID_IWMPEvents_ }, { this, IID_IWMPEvents2_ },
                                   { this, IID_IWMPEvents3_ }, { this, IID_IWMPEvents4_ } };

    WindowsMediaPlayerImpl()
    {
        wmp_default_extent(&extent_);
        auto *pl = new (std::nothrow) WmpPlaylistImpl(u"Playlist1");
        if (pl) cur_playlist_ = make_com_shared(static_cast<IWMPPlaylist_ *>(pl), false);
    }

    ~WindowsMediaPlayerImpl()
    {
        destroy_host_window();
        cur_playlist_.reset();
        cur_media_.reset();
        media_col_.reset();
        playlist_col_.reset();
        cdrom_col_.reset();
        closed_cap_.reset();
        err_obj_.reset();
        dvd_obj_.reset();
        player_app_.reset();
        client_site_.reset();
        moniker_.reset();
        advises_.clear();
        pthread_mutex_destroy(&lock_);
    }

    void destroy_host_window()
    {
        HWND h = nullptr;
        pthread_mutex_lock(&lock_);
        h = hwnd_;
        hwnd_ = nullptr;
        in_place_active_ = false;
        pthread_mutex_unlock(&lock_);
        if (h) {
            typedef BOOL (WINAPI *dw_t)(HWND);
            auto fn = (dw_t)tt_builtin_lookup("user32", "DestroyWindow");
            if (fn) fn(h);
        }
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if ((!outer() && g == IID_IUnknown) || g == IID_IDispatch_ || g == IID_IWMPCore_ ||
            g == IID_IWMPCore2_ || g == IID_IWMPCore3_ || g == IID_IWMPPlayer4_) {
            AddRef();
            *out = static_cast<IWMPPlayer4_ *>(this);
            return S_OK;
        }
        if (g == IID_IWMPPlayer_) {
            AddRef();
            *out = static_cast<IWMPPlayer_ *>(&wmp1_);
            return S_OK;
        }
        if (g == IID_IOleObject_) {
            AddRef();
            *out = static_cast<IOleObject_ *>(&ole_);
            return S_OK;
        }
        if (g == IID_IPersist || g == IID_IPersistStreamInit_) {
            AddRef();
            *out = static_cast<IPersistStreamInit_wmp *>(&persist_);
            return S_OK;
        }
        if (g == IID_IWMPSettings_) {
            AddRef();
            *out = static_cast<IWMPSettings_ *>(&settings_);
            return S_OK;
        }
        if (g == IID_IProvideClassInfo_ || g == IID_IProvideClassInfo2_) {
            AddRef();
            *out = static_cast<IProvideClassInfo2_wmp *>(&pci_);
            return S_OK;
        }
        if (g == IID_IConnectionPointContainer_) {
            AddRef();
            *out = static_cast<IConnectionPointContainer_wmp *>(&cpc_);
            return S_OK;
        }
        if (g == IID_IOleWindow_ || g == IID_IOleInPlaceObject_ || g == IID_IOleInPlaceObjectWindowless_) {
            AddRef();
            *out = static_cast<IOleInPlaceObjectWindowless_wmp *>(&inplace_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    WMP_DISPATCH_BY_NAME(IWMPPlayer4_, kWmpPlayer4Table)

    HRESULT WINAPI close() override
    {
        std::shared_ptr<IWMPMedia_> old;   /* released after the lock */
        pthread_mutex_lock(&lock_);
        url_.clear();
        cur_media_url_.clear();
        cur_media_name_.clear();
        has_cur_media_ = false;
        old.swap(cur_media_);
        open_state_ = 0;
        play_state_ = 1;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    static void query_site_container(const std::shared_ptr<tt::IUnknown> &site)
    {
        if (!site || !tt_probe_com_iface(site.get(), 3, true)) return;
        IOleClientSite_wmp *cs = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = site->QueryInterface(IID_IOleClientSite_, (void **)&cs); }
        if (qhr >= 0 && cs) {
            if (tt_probe_com_slots(cs, { 5 })) {
                void *cont = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = cs->GetContainer(&cont); }
                if (ghr >= 0 && cont) tt::com_release_safe(static_cast<tt::IUnknown *>(cont));
            }
            tt::com_release_safe(cs);
        }
    }
    static void query_site_usermode(const std::shared_ptr<tt::IUnknown> &site)
    {
        if (!site || !tt_probe_com_iface(site.get(), 3, true)) return;
        IDispatch *disp = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = site->QueryInterface(IID_IDispatch_, (void **)&disp); }
        if (qhr >= 0 && disp) {
            if (tt_probe_com_slots(disp, { 6 })) {
                DISPPARAMS dp{};
                VARIANT v;
                tt_VariantInit(&v);
                {
                    tt::AppCall app;
                    (void)disp->Invoke(-709 /* DISPID_AMBIENT_USERMODE */, GUID_NULL_, 0, 2 /* DISPATCH_PROPERTYGET */,
                                       &dp, &v, nullptr, nullptr);
                }
                (void)tt_VariantClear(&v);
            }
            tt::com_release_safe(disp);
        }
    }
    void fire_wmp_event(DISPID dispid, LONG val)
    {
        std::vector<std::shared_ptr<tt::IUnknown>> sinks;
        for (WmpConnectionPoint &cp : cps_) {
            if (cp.iid_ == IID__WMPOCXEvents_) {
                pthread_mutex_lock(&cp.lock_);
                for (const auto &kv : cp.sinks_) sinks.push_back(kv.second);
                pthread_mutex_unlock(&cp.lock_);
            }
        }
        for (const auto &sp : sinks) {
            if (!sp || !tt_probe_com_iface(sp.get(), 3, true)) continue;
            IDispatch *d = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = sp->QueryInterface(IID_IDispatch_, (void **)&d); }
            if (qhr >= 0 && d) {
                if (tt_probe_com_slots(d, { 6 })) {
                    VARIANT arg;
                    tt_VariantInit(&arg);
                    arg.vt = VT_I4;
                    arg.lVal = val;
                    DISPPARAMS dp{ &arg, nullptr, 1, 0 };
                    tt::AppCall app;
                    (void)d->Invoke(dispid, GUID_NULL_, 0, 1 /* DISPATCH_METHOD */, &dp, nullptr, nullptr, nullptr);
                }
                tt::com_release_safe(d);
            }
        }
    }

    HRESULT WINAPI get_URL(BSTR *pbstrURL) override
    {
        if (!pbstrURL || !tt_mem_writable(pbstrURL, sizeof(*pbstrURL))) return E_POINTER;
        std::shared_ptr<tt::IUnknown> site;
        pthread_mutex_lock(&lock_);
        std::u16string u = url_;
        site = client_site_;
        pthread_mutex_unlock(&lock_);
        query_site_usermode(site);
        *pbstrURL = alloc_bstr_u16(u);
        return *pbstrURL ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_URL(BSTR pbstrURL) override
    {
        std::u16string u;
        if (pbstrURL) {
            if (!safe_read_wstr(pbstrURL, 4096, &u)) return E_POINTER;
        }
        std::shared_ptr<tt::IUnknown> site;
        std::shared_ptr<IWMPMedia_> old;   /* released after the lock */
        bool auto_start = true;
        pthread_mutex_lock(&lock_);
        site = client_site_;
        auto_start = (auto_start_ != VARIANT_FALSE);
        url_ = u;
        cur_pos_ = 0.0;
        old.swap(cur_media_);
        if (u.empty()) {
            cur_media_url_.clear();
            cur_media_name_.clear();
            has_cur_media_ = false;
            media_opened_ = false;
            open_state_ = 0;
        } else {
            cur_media_url_ = u;
            cur_media_name_ = wmp_default_media_name(u);
            has_cur_media_ = true;
            media_opened_ = auto_start;
            open_state_ = auto_start ? 13 /* wmposMediaOpen */ : 6 /* wmposPlaylistOpenNoMedia */;
            play_state_ = auto_start ? 1 /* wmppsStopped */ : 10 /* wmppsReady */;
        }
        pthread_mutex_unlock(&lock_);
        query_site_container(site);
        query_site_usermode(site);
        if (!u.empty()) {
            fire_wmp_event(5001 /* OPENSTATECHANGE */, 1 /* wmposPlaylistChanging */);
            fire_wmp_event(5001 /* OPENSTATECHANGE */, 6 /* wmposPlaylistOpenNoMedia */);
            fire_wmp_event(5001 /* OPENSTATECHANGE */, 7 /* wmposPlaylistChanged */);
            fire_wmp_event(5101 /* PLAYSTATECHANGE */, 9 /* wmppsTransitioning */);
            if (!auto_start) {
                fire_wmp_event(5101 /* PLAYSTATECHANGE */, 10 /* wmppsReady */);
            } else {
                fire_wmp_event(5001 /* OPENSTATECHANGE */, 21 /* wmposOpeningUnknownURL */);
                fire_wmp_event(5001 /* OPENSTATECHANGE */, 13 /* wmposMediaOpen */);
                fire_wmp_event(5101 /* PLAYSTATECHANGE */, 3 /* wmppsPlaying */);
                fire_wmp_event(5101 /* PLAYSTATECHANGE */, 8 /* wmppsMediaEnded */);
                fire_wmp_event(5101 /* PLAYSTATECHANGE */, 1 /* wmppsStopped */);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_openState(LONG *pwmpos) override
    {
        return locked_poke_field(lock_, open_state_, pwmpos);
    }
    HRESULT WINAPI get_playState(LONG *pwmpps) override
    {
        return locked_poke_field(lock_, play_state_, pwmpps);
    }
    HRESULT WINAPI get_controls(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        auto *c = new (std::nothrow) WmpControlsImpl(this);
        if (!c) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = c;
        return S_OK;
    }
    HRESULT WINAPI get_settings(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        AddRef();
        *pp = static_cast<IWMPSettings_ *>(&settings_);
        return S_OK;
    }
    HRESULT WINAPI get_currentMedia(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string u, n;
        bool has = false;
        std::shared_ptr<IWMPMedia_> m, fresh;
        pthread_mutex_lock(&lock_);
        has = has_cur_media_;
        if (has) { m = cur_media_; u = cur_media_url_; n = cur_media_name_; }
        pthread_mutex_unlock(&lock_);
        if (!has) return S_FALSE;
        if (!m) {   /* the same object on every call until the media changes (M6) */
            auto *raw = new (std::nothrow) WmpMediaImpl(u, std::move(n));
            if (!raw) return E_OUTOFMEMORY;
            fresh = make_com_shared(static_cast<IWMPMedia_ *>(raw), false);
            pthread_mutex_lock(&lock_);
            if (!cur_media_ && has_cur_media_ && cur_media_url_ == u) cur_media_ = fresh;
            m = cur_media_ ? cur_media_ : fresh;
            pthread_mutex_unlock(&lock_);
        }
        m->AddRef();
        *pp = m.get();
        return S_OK;
    }
    HRESULT WINAPI put_currentMedia(IDispatch *p) override
    {
        std::shared_ptr<IWMPMedia_> old;   /* released after the lock */
        if (!p) {
            pthread_mutex_lock(&lock_);
            has_cur_media_ = false;
            cur_media_url_.clear();
            cur_media_name_.clear();
            old.swap(cur_media_);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        if (!tt_probe_com_iface(p, 3, true)) return E_POINTER;
        tt::CallRefs refs;
        IWMPMedia_ *m = nullptr;
        HRESULT mqhr;
        { tt::AppCall app; mqhr = p->QueryInterface(IID_IWMPMedia_, (void **)&m); }
        if (mqhr < 0 || !m) return E_INVALIDARG;
        refs.hold(m, [](void *x) { tt::com_release_safe(static_cast<IWMPMedia_ *>(x)); });
        if (!tt_probe_com_slots(m, { 8, 9, 18, 19, 20 })) return E_INVALIDARG;
        auto free_bstr = [](void *x) { tt_SysFreeString(static_cast<BSTR>(x)); };
        BSTR bu = nullptr, bn = nullptr;
        std::u16string u, n;
        {
            HRESULT uhr = E_FAIL;
            { tt::AppCall app; uhr = m->get_sourceURL(&bu); }
            if (uhr == S_OK && bu) { refs.hold(bu, free_bstr); safe_read_wstr(bu, 4096, &u); refs.undo(bu); }
            HRESULT nhr = E_FAIL;
            { tt::AppCall app; nhr = m->get_name(&bn); }
            if (nhr == S_OK && bn) { refs.hold(bn, free_bstr); safe_read_wstr(bn, 4096, &n); refs.undo(bn); }
        }
        /* Real Windows (Wine wmp/tests/media.c:540) returns a distinct IWMPMedia wrapper after
         * put_currentMedia(m), while repeated get_currentMedia calls share that cached object (M6). */
        auto *copy = new (std::nothrow) WmpMediaImpl(u, n);
        if (!copy) return E_OUTOFMEMORY;
        refs.hold(copy, [](void *x) { static_cast<WmpMediaImpl *>(x)->Release(); });
        {
            LONG ac = 0;
            HRESULT ahr;
            { tt::AppCall app; ahr = m->get_attributeCount(&ac); }
            if (ahr == S_OK && ac > 0 && ac <= 256) {
                for (LONG i = 0; i < ac; ++i) {
                    BSTR k = nullptr, v = nullptr;
                    HRESULT nhr;
                    { tt::AppCall app; nhr = m->getAttributeName(i, &k); }
                    if (nhr == S_OK && k) {
                        refs.hold(k, free_bstr);
                        HRESULT ihr;
                        { tt::AppCall app; ihr = m->getItemInfo(k, &v); }
                        if (ihr == S_OK && v) {
                            refs.hold(v, free_bstr);
                            (void)copy->setItemInfo(k, v);
                            refs.undo(v);
                        }
                        refs.undo(k);
                    }
                }
            }
        }
        refs.undo(m);
        refs.give(copy);
        std::shared_ptr<IWMPMedia_> next = make_com_shared(static_cast<IWMPMedia_ *>(copy), false);
        std::shared_ptr<tt::IUnknown> site;
        pthread_mutex_lock(&lock_);
        site = client_site_;
        old.swap(cur_media_);
        cur_media_.swap(next);
        cur_media_url_ = u;
        cur_media_name_ = std::move(n);
        url_ = std::move(u);
        has_cur_media_ = true;
        open_state_ = 13;
        pthread_mutex_unlock(&lock_);
        query_site_container(site);
        return S_OK;
    }
    HRESULT WINAPI get_mediaCollection(IDispatch **pp) override;
    HRESULT WINAPI get_playlistCollection(IDispatch **pp) override;
    HRESULT WINAPI get_versionInfo(BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(*pbstr))) return E_POINTER;
        *pbstr = alloc_bstr_u16(u"12.0." TT_WIN_BUILD_U16 u".1");
        return *pbstr ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI launchURL(BSTR url) override
    {
        if (!url) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(url, 4096, &s) || s.empty()) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI get_network(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        auto *n = new (std::nothrow) WmpNetworkImpl(this);
        if (!n) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = n;
        return S_OK;
    }
    HRESULT WINAPI get_currentPlaylist(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::shared_ptr<IWMPPlaylist_> pl;
        pthread_mutex_lock(&lock_);
        pl = cur_playlist_;
        pthread_mutex_unlock(&lock_);
        if (!pl) return E_OUTOFMEMORY;
        pl->AddRef();
        *pp = pl.get();
        return S_OK;
    }
    HRESULT WINAPI put_currentPlaylist(IDispatch *p) override
    {
        if (!p || !tt_probe_com_iface(p, 3, true)) return E_POINTER;
        IWMPPlaylist_ *pl = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = p->QueryInterface(IID_IWMPPlaylist_, (void **)&pl); }
        if (qhr < 0 || !pl || !tt_probe_com_iface(pl, 3, true)) { if (qhr >= 0 && pl) tt::com_release_safe(pl); return E_INVALIDARG; }
        std::shared_ptr<IWMPPlaylist_> sp = make_com_shared(pl, false);   /* M6: this playlist, items and all */
        std::shared_ptr<IWMPPlaylist_> old;
        pthread_mutex_lock(&lock_);
        old.swap(cur_playlist_);
        cur_playlist_.swap(sp);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_cdromCollection(IDispatch **pp) override;
    HRESULT WINAPI get_closedCaption(IDispatch **pp) override;
    HRESULT WINAPI get_isOnline(VARIANT_BOOL *pf) override
    {
        if (!pf || !tt_mem_writable(pf, sizeof(*pf))) return E_POINTER;
        *pf = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_Error(IDispatch **pp) override;
    HRESULT WINAPI get_status(BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(*pbstr))) return E_POINTER;
        *pbstr = alloc_bstr_u16(u"Ready");
        return *pbstr ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_dvd(IDispatch **pp) override;
    HRESULT WINAPI newPlaylist(BSTR bstrName, BSTR, IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string nm;
        if (bstrName && !safe_read_wstr(bstrName, 4096, &nm)) return E_POINTER;
        auto *pl = new (std::nothrow) WmpPlaylistImpl(std::move(nm));
        if (!pl) return E_OUTOFMEMORY;
        *pp = pl;
        return S_OK;
    }
    HRESULT WINAPI newMedia(BSTR bstrURL, IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string u;
        if (bstrURL && !safe_read_wstr(bstrURL, 4096, &u)) return E_POINTER;
        auto *m = new (std::nothrow) WmpMediaImpl(std::move(u));
        if (!m) return E_OUTOFMEMORY;
        *pp = m;
        return S_OK;
    }
    HRESULT WINAPI get_enabled(VARIANT_BOOL *pb) override { return locked_poke_field(lock_, enabled_, pb); }
    HRESULT WINAPI put_enabled(VARIANT_BOOL pb) override { pthread_mutex_lock(&lock_); enabled_ = pb ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI get_fullScreen(VARIANT_BOOL *pb) override { return locked_poke_field(lock_, fullscreen_, pb); }
    HRESULT WINAPI put_fullScreen(VARIANT_BOOL pb) override { pthread_mutex_lock(&lock_); fullscreen_ = pb ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI get_enableContextMenu(VARIANT_BOOL *pb) override { return locked_poke_field(lock_, ctx_menu_, pb); }
    HRESULT WINAPI put_enableContextMenu(VARIANT_BOOL pb) override { pthread_mutex_lock(&lock_); ctx_menu_ = pb ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI put_uiMode(BSTR pbstrMode) override
    {
        if (!pbstrMode) return E_POINTER;
        std::u16string m;
        if (!safe_read_wstr(pbstrMode, 64, &m)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        ui_mode_ = std::move(m);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_uiMode(BSTR *pbstrMode) override
    {
        if (!pbstrMode || !tt_mem_writable(pbstrMode, sizeof(*pbstrMode))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string m = ui_mode_;
        pthread_mutex_unlock(&lock_);
        *pbstrMode = alloc_bstr_u16(m);
        return *pbstrMode ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_stretchToFit(VARIANT_BOOL *pb) override { return locked_poke_field(lock_, stretch_, pb); }
    HRESULT WINAPI put_stretchToFit(VARIANT_BOOL pb) override { pthread_mutex_lock(&lock_); stretch_ = pb ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI get_windowlessVideo(VARIANT_BOOL *pb) override { return locked_poke_field(lock_, windowless_, pb); }
    HRESULT WINAPI put_windowlessVideo(VARIANT_BOOL pb) override { pthread_mutex_lock(&lock_); windowless_ = pb ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI get_isRemote(VARIANT_BOOL *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_playerApplication(IDispatch **pp) override;
    HRESULT WINAPI openPlayer(BSTR url) override { return put_URL(url); }
};

TT_GUID(IID_IWMPError_wmp,              0xa12dcf7d, 0x14ab, 0x4c1b, 0xa8, 0xcd, 0x63, 0x90, 0x9f, 0x06, 0x02, 0x5b);
TT_GUID(IID_IWMPClosedCaption_wmp,      0x4f2df574, 0xc588, 0x11d3, 0x9e, 0xd0, 0x00, 0xc0, 0x4f, 0xb6, 0xe9, 0x37);
TT_GUID(IID_IWMPCdromCollection_wmp,    0xee4c8fe2, 0x34b2, 0x11d3, 0xa3, 0xbf, 0x00, 0x60, 0x97, 0xc9, 0xb3, 0x44);
TT_GUID(IID_IWMPMediaCollection_wmp,    0x8363bc22, 0xb4b4, 0x4b19, 0x98, 0x9d, 0x1c, 0xd7, 0x65, 0x74, 0x9d, 0xd1);
TT_GUID(IID_IWMPPlaylistCollection_wmp, 0x10a13217, 0x23a7, 0x439b, 0xb1, 0xc0, 0xd8, 0x47, 0xc7, 0x9b, 0x77, 0x74);
TT_GUID(IID_IWMPPlaylistArray_wmp,      0x679409c0, 0x99f7, 0x11d3, 0x9f, 0xb7, 0x00, 0x10, 0x5a, 0xa6, 0x20, 0xbb);
TT_GUID(IID_IWMPStringCollection_wmp,   0x4a976298, 0x8c0d, 0x11d3, 0xb3, 0x89, 0x00, 0xc0, 0x4f, 0x68, 0x57, 0x4b);
TT_GUID(IID_IWMPDVD_wmp,                0x8da61686, 0x4668, 0x4a5c, 0xae, 0x5d, 0x80, 0x31, 0x93, 0x29, 0x3d, 0xbe);
TT_GUID(IID_IWMPPlayerApplication_wmp,  0x40897764, 0xceab, 0x47be, 0xad, 0x4a, 0x8e, 0x28, 0x53, 0x7f, 0x9b, 0xbf);

struct IWMPError_wmp : IDispatch {
    virtual HRESULT WINAPI clearErrorQueue() = 0;
    virtual HRESULT WINAPI get_errorCount(LONG *plNumErrors) = 0;
    virtual HRESULT WINAPI get_Item(LONG dwIndex, IDispatch **ppErrorItem) = 0;
    virtual HRESULT WINAPI webHelp() = 0;
};
struct IWMPClosedCaption_wmp : IDispatch {
    virtual HRESULT WINAPI get_SAMIStyle(BSTR *pbstrSAMIStyle) = 0;
    virtual HRESULT WINAPI put_SAMIStyle(BSTR bstrSAMIStyle) = 0;
    virtual HRESULT WINAPI get_SAMILang(BSTR *pbstrSAMILang) = 0;
    virtual HRESULT WINAPI put_SAMILang(BSTR bstrSAMILang) = 0;
    virtual HRESULT WINAPI get_SAMIFileName(BSTR *pbstrSAMIFileName) = 0;
    virtual HRESULT WINAPI put_SAMIFileName(BSTR bstrSAMIFileName) = 0;
    virtual HRESULT WINAPI get_captioningId(BSTR *pbstrCaptioningID) = 0;
    virtual HRESULT WINAPI put_captioningId(BSTR bstrCaptioningID) = 0;
};
struct IWMPCdromCollection_wmp : IDispatch {
    virtual HRESULT WINAPI get_count(LONG *plCount) = 0;
    virtual HRESULT WINAPI Item(LONG lIndex, IDispatch **ppItem) = 0;
    virtual HRESULT WINAPI getByDriveSpecifier(BSTR bstrDriveSpecifier, IDispatch **ppCdrom) = 0;
};
struct IWMPStringCollection_wmp : IDispatch {
    virtual HRESULT WINAPI get_count(LONG *plCount) = 0;
    virtual HRESULT WINAPI Item(LONG lIndex, BSTR *pbstrString) = 0;
};
struct IWMPPlaylistArray_wmp : IDispatch {
    virtual HRESULT WINAPI get_count(LONG *plCount) = 0;
    virtual HRESULT WINAPI Item(LONG lIndex, IWMPPlaylist_ **ppItem) = 0;
};
struct IWMPMediaCollection_wmp : IDispatch {
    virtual HRESULT WINAPI add(BSTR bstrURL, IWMPMedia_ **ppItem) = 0;
    virtual HRESULT WINAPI getAll(IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI getByName(BSTR bstrName, IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI getByGenre(BSTR bstrGenre, IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI getByAuthor(BSTR bstrAuthor, IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI getByAlbum(BSTR bstrAlbum, IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI getByAttribute(BSTR bstrAttribute, BSTR bstrValue, IWMPPlaylist_ **ppMediaItems) = 0;
    virtual HRESULT WINAPI remove(IWMPMedia_ *pItem, VARIANT_BOOL varfDeleteFile) = 0;
    virtual HRESULT WINAPI getAttributeStringCollection(BSTR bstrAttribute, BSTR bstrMediaType, IWMPStringCollection_wmp **ppSC) = 0;
    virtual HRESULT WINAPI getMediaAtom(BSTR bstrItemName, LONG *plAtom) = 0;
    virtual HRESULT WINAPI setDeleted(IWMPMedia_ *pItem, VARIANT_BOOL varfIsDeleted) = 0;
    virtual HRESULT WINAPI isDeleted(IWMPMedia_ *pItem, VARIANT_BOOL *pvarfIsDeleted) = 0;
};
struct IWMPPlaylistCollection_wmp : IDispatch {
    virtual HRESULT WINAPI newPlaylist(BSTR bstrName, IWMPPlaylist_ **ppItem) = 0;
    virtual HRESULT WINAPI getAll(IWMPPlaylistArray_wmp **ppPlaylistArray) = 0;
    virtual HRESULT WINAPI getByName(BSTR bstrName, IWMPPlaylistArray_wmp **ppPlaylistArray) = 0;
    virtual HRESULT WINAPI remove(IWMPPlaylist_ *pItem) = 0;
    virtual HRESULT WINAPI setDeleted(IWMPPlaylist_ *pItem, VARIANT_BOOL varfIsDeleted) = 0;
    virtual HRESULT WINAPI isDeleted(IWMPPlaylist_ *pItem, VARIANT_BOOL *pvarfIsDeleted) = 0;
    virtual HRESULT WINAPI importPlaylist(IWMPPlaylist_ *pItem, IWMPPlaylist_ **ppImportedItem) = 0;
};
struct IWMPDVD_wmp : IDispatch {
    virtual HRESULT WINAPI get_isAvailable(BSTR bstrItem, VARIANT_BOOL *pIsAvailable) = 0;
    virtual HRESULT WINAPI get_domain(BSTR *strDomain) = 0;
    virtual HRESULT WINAPI topMenu() = 0;
    virtual HRESULT WINAPI titleMenu() = 0;
    virtual HRESULT WINAPI back() = 0;
    virtual HRESULT WINAPI resume() = 0;
};
struct IWMPPlayerApplication_wmp : IDispatch {
    virtual HRESULT WINAPI switchToPlayerApplication() = 0;
    virtual HRESULT WINAPI switchToControl() = 0;
    virtual HRESULT WINAPI get_playerDocked(VARIANT_BOOL *pbPlayerDocked) = 0;
    virtual HRESULT WINAPI get_hasDisplay(VARIANT_BOOL *pbHasDisplay) = 0;
};

static constexpr tt::DispMember kWmpErrorDisp[] = {
    TT_DISP_METHOD(IWMPError_wmp, clearErrorQueue, "", 851),
    TT_DISP_GET(IWMPError_wmp, errorCount, 852),
    tt::disp_get<&IWMPError_wmp::get_Item>("Item dwIndex", 853),
    TT_DISP_METHOD(IWMPError_wmp, webHelp, "", 854),
};
static constexpr tt::DispTable kWmpErrorTable = { kWmpErrorDisp, std::size(kWmpErrorDisp) };

static constexpr tt::DispMember kWmpClosedCaptionDisp[] = {
    TT_DISP_PROP(IWMPClosedCaption_wmp, SAMIStyle, 951),
    TT_DISP_PROP(IWMPClosedCaption_wmp, SAMILang, 952),
    TT_DISP_PROP(IWMPClosedCaption_wmp, SAMIFileName, 953),
    TT_DISP_PROP(IWMPClosedCaption_wmp, captioningId, 954),
};
static constexpr tt::DispTable kWmpClosedCaptionTable = { kWmpClosedCaptionDisp, std::size(kWmpClosedCaptionDisp) };

static constexpr tt::DispMember kWmpCdromCollectionDisp[] = {
    TT_DISP_GET(IWMPCdromCollection_wmp, count, 301),
    TT_DISP_METHOD(IWMPCdromCollection_wmp, Item, " lIndex", 302),
    TT_DISP_METHOD(IWMPCdromCollection_wmp, getByDriveSpecifier, " bstrDriveSpecifier", 303),
};
static constexpr tt::DispTable kWmpCdromCollectionTable = { kWmpCdromCollectionDisp, std::size(kWmpCdromCollectionDisp) };

static constexpr tt::DispMember kWmpStringCollectionDisp[] = {
    TT_DISP_GET(IWMPStringCollection_wmp, count, 401),
    TT_DISP_METHOD(IWMPStringCollection_wmp, Item, " lIndex", 402),
};
static constexpr tt::DispTable kWmpStringCollectionTable = { kWmpStringCollectionDisp, std::size(kWmpStringCollectionDisp) };

static constexpr tt::DispMember kWmpPlaylistArrayDisp[] = {
    TT_DISP_GET(IWMPPlaylistArray_wmp, count, 501),
    TT_DISP_METHOD(IWMPPlaylistArray_wmp, Item, " lIndex", 502),
};
static constexpr tt::DispTable kWmpPlaylistArrayTable = { kWmpPlaylistArrayDisp, std::size(kWmpPlaylistArrayDisp) };

static constexpr tt::DispMember kWmpMediaCollectionDisp[] = {
    TT_DISP_METHOD(IWMPMediaCollection_wmp, add, " bstrURL", 452),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getAll, "", 453),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getByName, " bstrName", 454),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getByGenre, " bstrGenre", 455),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getByAuthor, " bstrAuthor", 456),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getByAlbum, " bstrAlbum", 457),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getByAttribute, " bstrAttribute bstrValue", 458),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, remove, " pItem varfDeleteFile", 459),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getAttributeStringCollection, " bstrAttribute bstrMediaType", 461),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, getMediaAtom, " bstrItemName", 470),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, setDeleted, " pItem varfIsDeleted", 471),
    TT_DISP_METHOD(IWMPMediaCollection_wmp, isDeleted, " pItem", 472),
};
static constexpr tt::DispTable kWmpMediaCollectionTable = { kWmpMediaCollectionDisp, std::size(kWmpMediaCollectionDisp) };

static constexpr tt::DispMember kWmpPlaylistCollectionDisp[] = {
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, newPlaylist, " bstrName", 552),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, getAll, "", 553),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, getByName, " bstrName", 554),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, remove, " pItem", 556),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, setDeleted, " pItem varfIsDeleted", 560),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, isDeleted, " pItem", 561),
    TT_DISP_METHOD(IWMPPlaylistCollection_wmp, importPlaylist, " pItem", 562),
};
static constexpr tt::DispTable kWmpPlaylistCollectionTable = { kWmpPlaylistCollectionDisp, std::size(kWmpPlaylistCollectionDisp) };

static constexpr tt::DispMember kWmpDvdDisp[] = {
    tt::disp_get<&IWMPDVD_wmp::get_isAvailable>("isAvailable bstrItem", 1001),
    TT_DISP_GET(IWMPDVD_wmp, domain, 1002),
    TT_DISP_METHOD(IWMPDVD_wmp, topMenu, "", 1003),
    TT_DISP_METHOD(IWMPDVD_wmp, titleMenu, "", 1004),
    TT_DISP_METHOD(IWMPDVD_wmp, back, "", 1005),
    TT_DISP_METHOD(IWMPDVD_wmp, resume, "", 1006),
};
static constexpr tt::DispTable kWmpDvdTable = { kWmpDvdDisp, std::size(kWmpDvdDisp) };

static constexpr tt::DispMember kWmpPlayerAppDisp[] = {
    TT_DISP_METHOD(IWMPPlayerApplication_wmp, switchToPlayerApplication, "", 1101),
    TT_DISP_METHOD(IWMPPlayerApplication_wmp, switchToControl, "", 1102),
    TT_DISP_GET(IWMPPlayerApplication_wmp, playerDocked, 1103),
    TT_DISP_GET(IWMPPlayerApplication_wmp, hasDisplay, 1104),
};
static constexpr tt::DispTable kWmpPlayerAppTable = { kWmpPlayerAppDisp, std::size(kWmpPlayerAppDisp) };

class WmpErrorImpl final : public tt::Com<WmpErrorImpl, IWMPError_wmp> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPError_wmp) { AddRef(); *out = static_cast<IWMPError_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPError_wmp, kWmpErrorTable)
    HRESULT WINAPI clearErrorQueue() override { return S_OK; }
    HRESULT WINAPI get_errorCount(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI get_Item(LONG, IDispatch **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI webHelp() override { return S_OK; }
};

class WmpClosedCaptionImpl final : public tt::Com<WmpClosedCaptionImpl, IWMPClosedCaption_wmp> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string style_, lang_, file_, cap_id_;
public:
    ~WmpClosedCaptionImpl() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPClosedCaption_wmp) { AddRef(); *out = static_cast<IWMPClosedCaption_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPClosedCaption_wmp, kWmpClosedCaptionTable)
    HRESULT get_str(const std::u16string &src, BSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        std::u16string s = src;
        pthread_mutex_unlock(&lock_);
        *out = alloc_bstr_u16(s);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT put_str(std::u16string &dst, BSTR v)
    {
        std::u16string s;
        if (v && !safe_read_wstr(v, 4096, &s)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        dst = std::move(s);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_SAMIStyle(BSTR *pb) override { return get_str(style_, pb); }
    HRESULT WINAPI put_SAMIStyle(BSTR v) override { return put_str(style_, v); }
    HRESULT WINAPI get_SAMILang(BSTR *pb) override { return get_str(lang_, pb); }
    HRESULT WINAPI put_SAMILang(BSTR v) override { return put_str(lang_, v); }
    HRESULT WINAPI get_SAMIFileName(BSTR *pb) override { return get_str(file_, pb); }
    HRESULT WINAPI put_SAMIFileName(BSTR v) override { return put_str(file_, v); }
    HRESULT WINAPI get_captioningId(BSTR *pb) override { return get_str(cap_id_, pb); }
    HRESULT WINAPI put_captioningId(BSTR v) override { return put_str(cap_id_, v); }
};

class WmpCdromCollectionImpl final : public tt::Com<WmpCdromCollectionImpl, IWMPCdromCollection_wmp> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPCdromCollection_wmp) { AddRef(); *out = static_cast<IWMPCdromCollection_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPCdromCollection_wmp, kWmpCdromCollectionTable)
    HRESULT WINAPI get_count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI Item(LONG, IDispatch **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI getByDriveSpecifier(BSTR drv, IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!drv) return E_POINTER;
        return E_INVALIDARG;
    }
};

class WmpStringCollectionImpl final : public tt::Com<WmpStringCollectionImpl, IWMPStringCollection_wmp> {
    std::vector<std::u16string> items_;
public:
    explicit WmpStringCollectionImpl(std::vector<std::u16string> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPStringCollection_wmp) { AddRef(); *out = static_cast<IWMPStringCollection_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPStringCollection_wmp, kWmpStringCollectionTable)
    HRESULT WINAPI get_count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = (LONG)items_.size(); return S_OK; }
    HRESULT WINAPI Item(LONG idx, BSTR *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER;
        *pb = nullptr;
        if (idx < 0 || (size_t)idx >= items_.size()) return E_INVALIDARG;
        *pb = alloc_bstr_u16(items_[(size_t)idx]);
        return *pb ? S_OK : E_OUTOFMEMORY;
    }
};

class WmpPlaylistArrayImpl final : public tt::Com<WmpPlaylistArrayImpl, IWMPPlaylistArray_wmp> {
    std::vector<std::shared_ptr<IWMPPlaylist_>> items_;
public:
    explicit WmpPlaylistArrayImpl(std::vector<std::shared_ptr<IWMPPlaylist_>> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPPlaylistArray_wmp) { AddRef(); *out = static_cast<IWMPPlaylistArray_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPPlaylistArray_wmp, kWmpPlaylistArrayTable)
    HRESULT WINAPI get_count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER; *c = (LONG)items_.size(); return S_OK; }
    HRESULT WINAPI Item(LONG idx, IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (idx < 0 || (size_t)idx >= items_.size()) return E_INVALIDARG;
        *pp = items_[(size_t)idx].get();
        if (*pp) (*pp)->AddRef();
        return S_OK;
    }
};

class WmpMediaCollectionImpl final : public tt::Com<WmpMediaCollectionImpl, IWMPMediaCollection_wmp> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<IWMPMedia_>> items_;
public:
    ~WmpMediaCollectionImpl() { items_.clear(); pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPMediaCollection_wmp) { AddRef(); *out = static_cast<IWMPMediaCollection_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPMediaCollection_wmp, kWmpMediaCollectionTable)
    HRESULT WINAPI add(BSTR url, IWMPMedia_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!url) return E_POINTER;
        std::u16string u;
        if (!safe_read_wstr(url, 4096, &u)) return E_POINTER;
        auto *raw = new (std::nothrow) WmpMediaImpl(std::move(u));
        if (!raw) return E_OUTOFMEMORY;
        auto sp = make_com_shared(static_cast<IWMPMedia_ *>(raw), false);
        pthread_mutex_lock(&lock_);
        items_.push_back(sp);
        pthread_mutex_unlock(&lock_);
        sp->AddRef();
        *pp = sp.get();
        return S_OK;
    }
    HRESULT WINAPI getAll(IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        auto *pl = new (std::nothrow) WmpPlaylistImpl(u"All");
        if (!pl) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        pl->items_ = items_;
        pthread_mutex_unlock(&lock_);
        *pp = pl;
        return S_OK;
    }
    HRESULT WINAPI getByName(BSTR name, IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string want;
        if (name && !safe_read_wstr(name, 4096, &want)) return E_POINTER;
        std::vector<std::shared_ptr<IWMPMedia_>> snap;
        pthread_mutex_lock(&lock_);
        snap = items_;
        pthread_mutex_unlock(&lock_);
        auto *pl = new (std::nothrow) WmpPlaylistImpl(want);
        if (!pl) return E_OUTOFMEMORY;
        for (const auto &m : snap) {
            BSTR bn = nullptr;
            if (m->get_name(&bn) == S_OK && bn) {
                std::u16string mn;
                if (safe_read_wstr(bn, 4096, &mn) && mn == want) pl->items_.push_back(m);
                tt_SysFreeString(bn);
            }
        }
        *pp = pl;
        return S_OK;
    }
    HRESULT WINAPI getByGenre(BSTR v, IWMPPlaylist_ **pp) override { return getByAttribute((BSTR)DSW("Genre"), v, pp); }
    HRESULT WINAPI getByAuthor(BSTR v, IWMPPlaylist_ **pp) override { return getByAttribute((BSTR)DSW("Author"), v, pp); }
    HRESULT WINAPI getByAlbum(BSTR v, IWMPPlaylist_ **pp) override { return getByAttribute((BSTR)DSW("WM/AlbumTitle"), v, pp); }
    HRESULT WINAPI getByAttribute(BSTR attr, BSTR val, IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string k, v;
        if (attr && !safe_read_wstr(attr, 1024, &k)) return E_POINTER;
        if (val && !safe_read_wstr(val, 4096, &v)) return E_POINTER;
        std::vector<std::shared_ptr<IWMPMedia_>> snap;
        pthread_mutex_lock(&lock_);
        snap = items_;
        pthread_mutex_unlock(&lock_);
        auto *pl = new (std::nothrow) WmpPlaylistImpl(v);
        if (!pl) return E_OUTOFMEMORY;
        for (const auto &m : snap) {
            BSTR got = nullptr;
            if (attr && m->getItemInfo(attr, &got) == S_OK && got) {
                std::u16string s;
                if (safe_read_wstr(got, 4096, &s) && s == v) pl->items_.push_back(m);
                tt_SysFreeString(got);
            }
        }
        *pp = pl;
        return S_OK;
    }
    HRESULT WINAPI remove(IWMPMedia_ *pItem, VARIANT_BOOL) override
    {
        if (!pItem) return E_POINTER;
        std::shared_ptr<IWMPMedia_> drop;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < items_.size(); ++i) {
            if (items_[i].get() == pItem) { drop = std::move(items_[i]); items_.erase(items_.begin() + (ptrdiff_t)i); break; }
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI getAttributeStringCollection(BSTR, BSTR, IWMPStringCollection_wmp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = new (std::nothrow) WmpStringCollectionImpl({});
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI getMediaAtom(BSTR name, LONG *atom) override
    {
        if (!atom || !tt_mem_writable(atom, sizeof(*atom))) return E_POINTER;
        if (!name) return E_POINTER;
        *atom = 0;
        return S_OK;
    }
    HRESULT WINAPI setDeleted(IWMPMedia_ *p, VARIANT_BOOL) override { return p ? S_OK : E_POINTER; }
    HRESULT WINAPI isDeleted(IWMPMedia_ *p, VARIANT_BOOL *d) override
    {
        if (!p || !d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
        *d = VARIANT_FALSE;
        return S_OK;
    }
};

class WmpPlaylistCollectionImpl final : public tt::Com<WmpPlaylistCollectionImpl, IWMPPlaylistCollection_wmp> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<IWMPPlaylist_>> items_;
public:
    ~WmpPlaylistCollectionImpl() { items_.clear(); pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPPlaylistCollection_wmp) { AddRef(); *out = static_cast<IWMPPlaylistCollection_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPPlaylistCollection_wmp, kWmpPlaylistCollectionTable)
    HRESULT WINAPI newPlaylist(BSTR name, IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string nm;
        if (name && !safe_read_wstr(name, 4096, &nm)) return E_POINTER;
        auto *raw = new (std::nothrow) WmpPlaylistImpl(std::move(nm));
        if (!raw) return E_OUTOFMEMORY;
        auto sp = make_com_shared(static_cast<IWMPPlaylist_ *>(raw), false);
        pthread_mutex_lock(&lock_);
        items_.push_back(sp);
        pthread_mutex_unlock(&lock_);
        sp->AddRef();
        *pp = sp.get();
        return S_OK;
    }
    HRESULT WINAPI getAll(IWMPPlaylistArray_wmp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::vector<std::shared_ptr<IWMPPlaylist_>> snap;
        pthread_mutex_lock(&lock_);
        snap = items_;
        pthread_mutex_unlock(&lock_);
        *pp = new (std::nothrow) WmpPlaylistArrayImpl(std::move(snap));
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI getByName(BSTR name, IWMPPlaylistArray_wmp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        std::u16string want;
        if (name && !safe_read_wstr(name, 4096, &want)) return E_POINTER;
        std::vector<std::shared_ptr<IWMPPlaylist_>> snap, match;
        pthread_mutex_lock(&lock_);
        snap = items_;
        pthread_mutex_unlock(&lock_);
        for (const auto &pl : snap) {
            BSTR bn = nullptr;
            HRESULT ghr = E_FAIL;
            { tt::AppCall ac; ghr = pl->get_name(&bn); }
            if (ghr == S_OK && bn) {
                std::u16string pn;
                if (safe_read_wstr(bn, 4096, &pn) && pn == want) match.push_back(pl);
                tt_SysFreeString(bn);
            }
        }
        *pp = new (std::nothrow) WmpPlaylistArrayImpl(std::move(match));
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI remove(IWMPPlaylist_ *pItem) override
    {
        if (!pItem) return E_POINTER;
        std::shared_ptr<IWMPPlaylist_> drop;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < items_.size(); ++i) {
            if (items_[i].get() == pItem) { drop = std::move(items_[i]); items_.erase(items_.begin() + (ptrdiff_t)i); break; }
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI setDeleted(IWMPPlaylist_ *p, VARIANT_BOOL) override { return p ? S_OK : E_POINTER; }
    HRESULT WINAPI isDeleted(IWMPPlaylist_ *p, VARIANT_BOOL *d) override
    {
        if (!p || !d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER;
        *d = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI importPlaylist(IWMPPlaylist_ *pItem, IWMPPlaylist_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!pItem || !tt_probe_com_iface(pItem, 9, true)) return E_POINTER;
        auto sp = make_com_shared(pItem);
        pthread_mutex_lock(&lock_);
        items_.push_back(sp);
        pthread_mutex_unlock(&lock_);
        tt::com_addref_safe(sp.get());
        *pp = sp.get();
        return S_OK;
    }
};

class WmpDvdImpl final : public tt::Com<WmpDvdImpl, IWMPDVD_wmp> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPDVD_wmp) { AddRef(); *out = static_cast<IWMPDVD_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPDVD_wmp, kWmpDvdTable)
    HRESULT WINAPI get_isAvailable(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_domain(BSTR *pb) override { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; *pb = alloc_bstr_u16({}); return *pb ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI topMenu() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI titleMenu() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI back() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
    HRESULT WINAPI resume() override { return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_; }
};

class WmpPlayerAppImpl final : public tt::Com<WmpPlayerAppImpl, IWMPPlayerApplication_wmp> {
    VARIANT_BOOL docked_ = VARIANT_TRUE;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDispatch_ || g == IID_IWMPPlayerApplication_wmp) { AddRef(); *out = static_cast<IWMPPlayerApplication_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    WMP_DISPATCH_BY_NAME(IWMPPlayerApplication_wmp, kWmpPlayerAppTable)
    HRESULT WINAPI switchToPlayerApplication() override { __atomic_store_n(&docked_, VARIANT_FALSE, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI switchToControl() override { __atomic_store_n(&docked_, VARIANT_TRUE, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI get_playerDocked(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = __atomic_load_n(&docked_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI get_hasDisplay(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
};

template <class T>
static HRESULT wmp_get_cached_subobj(pthread_mutex_t &lk, std::shared_ptr<IDispatch> &slot, IDispatch **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
    *pp = nullptr;
    std::shared_ptr<IDispatch> cur;
    pthread_mutex_lock(&lk);
    cur = slot;
    pthread_mutex_unlock(&lk);
    if (!cur) {
        auto *raw = new (std::nothrow) T();
        if (!raw) return E_OUTOFMEMORY;
        std::shared_ptr<IDispatch> fresh = make_com_shared(static_cast<IDispatch *>(raw), false);
        pthread_mutex_lock(&lk);
        if (!slot) slot = fresh;
        cur = slot;
        pthread_mutex_unlock(&lk);
    }
    cur->AddRef();
    *pp = cur.get();
    return S_OK;
}
HRESULT WINAPI WindowsMediaPlayerImpl::get_mediaCollection(IDispatch **pp) { return wmp_get_cached_subobj<WmpMediaCollectionImpl>(lock_, media_col_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_playlistCollection(IDispatch **pp) { return wmp_get_cached_subobj<WmpPlaylistCollectionImpl>(lock_, playlist_col_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_cdromCollection(IDispatch **pp) { return wmp_get_cached_subobj<WmpCdromCollectionImpl>(lock_, cdrom_col_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_closedCaption(IDispatch **pp) { return wmp_get_cached_subobj<WmpClosedCaptionImpl>(lock_, closed_cap_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_Error(IDispatch **pp) { return wmp_get_cached_subobj<WmpErrorImpl>(lock_, err_obj_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_dvd(IDispatch **pp) { return wmp_get_cached_subobj<WmpDvdImpl>(lock_, dvd_obj_, pp); }
HRESULT WINAPI WindowsMediaPlayerImpl::get_playerApplication(IDispatch **pp) { return wmp_get_cached_subobj<WmpPlayerAppImpl>(lock_, player_app_, pp); }

WmpConnectionPoint::WmpConnectionPoint(WindowsMediaPlayerImpl *o, const GUID &iid) : owner_(o), iid_(iid) {}
WmpConnectionPoint::~WmpConnectionPoint()
{
    sinks_.clear();
    pthread_mutex_destroy(&lock_);
}
ULONG WINAPI WmpConnectionPoint::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpConnectionPoint::Release() { return owner_->Release(); }
HRESULT WINAPI WmpConnectionPoint::GetConnectionPointContainer(IConnectionPointContainer_wmp **ppCPC)
{
    if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(*ppCPC))) return E_POINTER;
    owner_->AddRef();
    *ppCPC = &owner_->cpc_;
    return S_OK;
}

WmpControlsImpl::WmpControlsImpl(WindowsMediaPlayerImpl *o) : owner_(o) { owner_->AddRef(); }
WmpControlsImpl::~WmpControlsImpl() { owner_->Release(); }
HRESULT WINAPI WmpControlsImpl::get_isAvailable(BSTR, VARIANT_BOOL *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    bool has = owner_->has_cur_media_;
    pthread_mutex_unlock(&owner_->lock_);
    *p = has ? VARIANT_TRUE : VARIANT_FALSE;
    return S_OK;
}
HRESULT WINAPI WmpControlsImpl::play()
{
    bool has = false, first_open = false;
    pthread_mutex_lock(&owner_->lock_);
    has = owner_->has_cur_media_;
    if (has) {
        first_open = !owner_->media_opened_;
        owner_->media_opened_ = true;
        owner_->open_state_ = 13 /* wmposMediaOpen */;
        owner_->play_state_ = 3 /* wmppsPlaying */;
    }
    pthread_mutex_unlock(&owner_->lock_);
    if (!has) return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_;
    if (first_open) {
        owner_->fire_wmp_event(5001 /* OPENSTATECHANGE */, 21 /* wmposOpeningUnknownURL */);
        owner_->fire_wmp_event(5001 /* OPENSTATECHANGE */, 13 /* wmposMediaOpen */);
        owner_->fire_wmp_event(5101 /* PLAYSTATECHANGE */, 9 /* wmppsTransitioning */);
    }
    owner_->fire_wmp_event(5101 /* PLAYSTATECHANGE */, 3 /* wmppsPlaying */);
    return S_OK;
}
HRESULT WINAPI WmpControlsImpl::stop()
{
    pthread_mutex_lock(&owner_->lock_);
    bool was_playing = (owner_->play_state_ == 3 || owner_->play_state_ == 2);
    owner_->play_state_ = 1 /* wmppsStopped */;
    owner_->cur_pos_ = 0.0;
    pthread_mutex_unlock(&owner_->lock_);
    if (!was_playing) return NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_;
    owner_->fire_wmp_event(5101 /* PLAYSTATECHANGE */, 1 /* wmppsStopped */);
    return S_OK;
}
HRESULT WINAPI WmpControlsImpl::get_currentPosition(double *p)
{
    return locked_poke_field(owner_->lock_, owner_->cur_pos_, p);
}
HRESULT WINAPI WmpControlsImpl::put_currentPosition(double v)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->cur_pos_ = v;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI WmpControlsImpl::pause()
{
    pthread_mutex_lock(&owner_->lock_);
    bool was_playing = (owner_->play_state_ == 3);
    if (was_playing) owner_->play_state_ = 2 /* wmppsPaused */;
    pthread_mutex_unlock(&owner_->lock_);
    return was_playing ? S_OK : NS_S_WMPCORE_COMMAND_NOT_AVAILABLE_;
}
HRESULT WINAPI WmpControlsImpl::get_currentItem(IWMPMedia_ **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;   /* H2: before a media object is made */
    *pp = nullptr;
    IDispatch *d = nullptr;
    HRESULT hr = owner_->get_currentMedia(&d);
    *pp = static_cast<IWMPMedia_ *>(d);
    return hr;
}
HRESULT WINAPI WmpControlsImpl::put_currentItem(IWMPMedia_ *p) { return owner_->put_currentMedia(p); }

WmpNetworkImpl::WmpNetworkImpl(WindowsMediaPlayerImpl *o) : owner_(o) { owner_->AddRef(); }
WmpNetworkImpl::~WmpNetworkImpl() { owner_->Release(); }

HRESULT WINAPI WmpSettingsTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpSettingsTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpSettingsTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpSettingsTearOff::get_autoStart(VARIANT_BOOL *p) { return locked_poke_field(owner_->lock_, owner_->auto_start_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_autoStart(VARIANT_BOOL v) { pthread_mutex_lock(&owner_->lock_); owner_->auto_start_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_baseURL(BSTR *pb) { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; pthread_mutex_lock(&owner_->lock_); std::u16string s = owner_->base_url_; pthread_mutex_unlock(&owner_->lock_); *pb = alloc_bstr_u16(s); return *pb ? S_OK : E_OUTOFMEMORY; }
HRESULT WINAPI WmpSettingsTearOff::put_baseURL(BSTR pb) { std::u16string s; if (pb && !safe_read_wstr(pb, 4096, &s)) return E_POINTER; pthread_mutex_lock(&owner_->lock_); owner_->base_url_ = std::move(s); pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_defaultFrame(BSTR *pb) { if (!pb || !tt_mem_writable(pb, sizeof(*pb))) return E_POINTER; pthread_mutex_lock(&owner_->lock_); std::u16string s = owner_->default_frame_; pthread_mutex_unlock(&owner_->lock_); *pb = alloc_bstr_u16(s); return *pb ? S_OK : E_OUTOFMEMORY; }
HRESULT WINAPI WmpSettingsTearOff::put_defaultFrame(BSTR pb) { std::u16string s; if (pb && !safe_read_wstr(pb, 4096, &s)) return E_POINTER; pthread_mutex_lock(&owner_->lock_); owner_->default_frame_ = std::move(s); pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_invokeURLs(VARIANT_BOOL *p) { return locked_poke_field(owner_->lock_, owner_->invoke_urls_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_invokeURLs(VARIANT_BOOL v) { pthread_mutex_lock(&owner_->lock_); owner_->invoke_urls_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_mute(VARIANT_BOOL *p) { return locked_poke_field(owner_->lock_, owner_->mute_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_mute(VARIANT_BOOL v) { pthread_mutex_lock(&owner_->lock_); owner_->mute_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_playCount(LONG *p) { return locked_poke_field(owner_->lock_, owner_->play_count_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_playCount(LONG v) { if (v <= 0) return E_INVALIDARG; pthread_mutex_lock(&owner_->lock_); owner_->play_count_ = v; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_rate(double *p) { return locked_poke_field(owner_->lock_, owner_->rate_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_rate(double v) { if (!(v > 0.0)) return E_INVALIDARG; /* L1: NaN too */ pthread_mutex_lock(&owner_->lock_); owner_->rate_ = v; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_balance(LONG *p) { return locked_poke_field(owner_->lock_, owner_->balance_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_balance(LONG v) { if (v < -100) v = -100; if (v > 100) v = 100; pthread_mutex_lock(&owner_->lock_); owner_->balance_ = v; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_volume(LONG *p) { return locked_poke_field(owner_->lock_, owner_->volume_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_volume(LONG v) { if (v < 0) v = 0; if (v > 100) v = 100; pthread_mutex_lock(&owner_->lock_); owner_->volume_ = v; pthread_mutex_unlock(&owner_->lock_); return S_OK; }
HRESULT WINAPI WmpSettingsTearOff::get_enableErrorDialogs(VARIANT_BOOL *p) { return locked_poke_field(owner_->lock_, owner_->enable_err_dlgs_, p); }
HRESULT WINAPI WmpSettingsTearOff::put_enableErrorDialogs(VARIANT_BOOL v) { pthread_mutex_lock(&owner_->lock_); owner_->enable_err_dlgs_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&owner_->lock_); return S_OK; }

HRESULT WINAPI WmpProvideClassInfoTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpProvideClassInfoTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpProvideClassInfoTearOff::Release() { return owner_->Release(); }

HRESULT WINAPI WmpConnPointContainerTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpConnPointContainerTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpConnPointContainerTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpConnPointContainerTearOff::EnumConnectionPoints(void **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
    *pp = nullptr;
    std::vector<IConnectionPoint_wmp *> v;
    v.reserve(5);
    for (WmpConnectionPoint &cp : owner_->cps_) v.push_back(&cp);
    auto *e = new (std::nothrow) WmpEnumConnectionPointsImpl(std::move(v), 0);
    if (!e) return E_OUTOFMEMORY;
    *pp = static_cast<IEnumConnectionPoints_wmp *>(e);
    return S_OK;
}
HRESULT WINAPI WmpConnPointContainerTearOff::FindConnectionPoint(const GUID &riid, IConnectionPoint_wmp **ppCP)
{
    GUID g{};
    if (!probe_qi_args(riid, (void **)ppCP, &g)) return E_POINTER;
    for (WmpConnectionPoint &cp : owner_->cps_) {
        if (cp.iid_ == g) {
            cp.AddRef();
            *ppCP = &cp;
            return S_OK;
        }
    }
    return CONNECT_E_NOCONNECTION_;
}

HRESULT WINAPI WmpInPlaceTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpInPlaceTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpInPlaceTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpInPlaceTearOff::GetWindow(HWND *phwnd)
{
    if (!phwnd || !tt_mem_writable(phwnd, sizeof(*phwnd))) return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    HWND h = owner_->hwnd_;
    pthread_mutex_unlock(&owner_->lock_);
    *phwnd = h;
    return h ? S_OK : E_UNEXPECTED;
}
HRESULT WINAPI WmpInPlaceTearOff::ContextSensitiveHelp(BOOL f)
{
    pthread_mutex_lock(&owner_->lock_);
    owner_->help_mode_ = (f != 0);
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI WmpInPlaceTearOff::InPlaceDeactivate()
{
    std::shared_ptr<tt::IUnknown> site;
    HWND h = nullptr;
    bool was_active = false;
    pthread_mutex_lock(&owner_->lock_);
    was_active = owner_->in_place_active_;
    owner_->in_place_active_ = false;
    h = owner_->hwnd_;
    owner_->hwnd_ = nullptr;
    site = owner_->client_site_;
    pthread_mutex_unlock(&owner_->lock_);
    if (h) {
        typedef BOOL (WINAPI *dw_t)(HWND);
        auto fn = (dw_t)tt_builtin_lookup("user32", "DestroyWindow");
        if (fn) fn(h);
    }
    if (was_active && site && tt_probe_com_iface(site.get(), 3, true)) {
        IOleInPlaceSite_wmp *ips = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = site->QueryInterface(IID_IOleInPlaceSite_, (void **)&ips); }
        if (qhr >= 0 && ips) {
            if (tt_probe_com_slots(ips, { 11 })) { tt::AppCall app; (void)ips->OnInPlaceDeactivate(); }
            tt::com_release_safe(ips);
        }
    }
    return S_OK;
}
HRESULT WINAPI WmpInPlaceTearOff::SetObjectRects(const RECT *lprcPosRect, const RECT *)
{
    if (!lprcPosRect || !tt_mem_readable(lprcPosRect, sizeof(RECT))) return E_POINTER;
    RECT r{};
    memcpy(&r, lprcPosRect, sizeof(r));
    pthread_mutex_lock(&owner_->lock_);
    HWND h = owner_->hwnd_;
    pthread_mutex_unlock(&owner_->lock_);
    if (!h) return E_UNEXPECTED;
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    auto fn = (swp_t)tt_builtin_lookup("user32", "SetWindowPos");
    if (fn) fn(h, nullptr, r.left, r.top, clamp_rect_dim(r.left, r.right), clamp_rect_dim(r.top, r.bottom), 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
    return S_OK;
}

HRESULT WINAPI WmpPlayer1TearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpPlayer1TearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpPlayer1TearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpPlayer1TearOff::close() { return owner_->close(); }
HRESULT WINAPI WmpPlayer1TearOff::get_URL(BSTR *u) { return owner_->get_URL(u); }
HRESULT WINAPI WmpPlayer1TearOff::put_URL(BSTR u) { return owner_->put_URL(u); }
HRESULT WINAPI WmpPlayer1TearOff::get_openState(LONG *s) { return owner_->get_openState(s); }
HRESULT WINAPI WmpPlayer1TearOff::get_playState(LONG *s) { return owner_->get_playState(s); }
HRESULT WINAPI WmpPlayer1TearOff::get_controls(IDispatch **p) { return owner_->get_controls(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_settings(IDispatch **p) { return owner_->get_settings(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_currentMedia(IDispatch **p) { return owner_->get_currentMedia(p); }
HRESULT WINAPI WmpPlayer1TearOff::put_currentMedia(IDispatch *p) { return owner_->put_currentMedia(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_mediaCollection(IDispatch **p) { return owner_->get_mediaCollection(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_playlistCollection(IDispatch **p) { return owner_->get_playlistCollection(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_versionInfo(BSTR *v) { return owner_->get_versionInfo(v); }
HRESULT WINAPI WmpPlayer1TearOff::launchURL(BSTR u) { return owner_->launchURL(u); }
HRESULT WINAPI WmpPlayer1TearOff::get_network(IDispatch **p) { return owner_->get_network(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_currentPlaylist(IDispatch **p) { return owner_->get_currentPlaylist(p); }
HRESULT WINAPI WmpPlayer1TearOff::put_currentPlaylist(IDispatch *p) { return owner_->put_currentPlaylist(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_cdromCollection(IDispatch **p) { return owner_->get_cdromCollection(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_closedCaption(IDispatch **p) { return owner_->get_closedCaption(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_isOnline(VARIANT_BOOL *f) { return owner_->get_isOnline(f); }
HRESULT WINAPI WmpPlayer1TearOff::get_Error(IDispatch **p) { return owner_->get_Error(p); }
HRESULT WINAPI WmpPlayer1TearOff::get_status(BSTR *s) { return owner_->get_status(s); }
HRESULT WINAPI WmpPlayer1TearOff::get_enabled(VARIANT_BOOL *b) { return owner_->get_enabled(b); }
HRESULT WINAPI WmpPlayer1TearOff::put_enabled(VARIANT_BOOL b) { return owner_->put_enabled(b); }
HRESULT WINAPI WmpPlayer1TearOff::get_fullScreen(VARIANT_BOOL *b) { return owner_->get_fullScreen(b); }
HRESULT WINAPI WmpPlayer1TearOff::put_fullScreen(VARIANT_BOOL b) { return owner_->put_fullScreen(b); }
HRESULT WINAPI WmpPlayer1TearOff::get_enableContextMenu(VARIANT_BOOL *b) { return owner_->get_enableContextMenu(b); }
HRESULT WINAPI WmpPlayer1TearOff::put_enableContextMenu(VARIANT_BOOL b) { return owner_->put_enableContextMenu(b); }
HRESULT WINAPI WmpPlayer1TearOff::put_uiMode(BSTR m) { return owner_->put_uiMode(m); }
HRESULT WINAPI WmpPlayer1TearOff::get_uiMode(BSTR *m) { return owner_->get_uiMode(m); }

HRESULT WINAPI WmpOleObjectTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpOleObjectTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpOleObjectTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpOleObjectTearOff::SetClientSite(tt::IUnknown *site)
{
    if (site && !tt_probe_com_iface(site, 3, true)) return E_POINTER;
    std::shared_ptr<tt::IUnknown> next = make_com_shared(site);
    std::shared_ptr<tt::IUnknown> old;
    pthread_mutex_lock(&owner_->lock_);
    old.swap(owner_->client_site_);
    owner_->client_site_ = next;
    pthread_mutex_unlock(&owner_->lock_);
    if (next) {
        WindowsMediaPlayerImpl::query_site_container(next);
        IOleControlSite_wmp *ocs = nullptr;
        HRESULT ohr;
        { tt::AppCall app; ohr = next->QueryInterface(IID_IOleControlSite_, (void **)&ocs); }
        if (ohr >= 0 && ocs) {
            if (tt_probe_com_slots(ocs, { 5 })) {
                IDispatch *ext = nullptr;
                HRESULT ehr;
                { tt::AppCall app; ehr = ocs->GetExtendedControl(&ext); }
                if (ehr >= 0 && ext) tt::com_release_safe(ext);
            }
            tt::com_release_safe(ocs);
        }
        IOleInPlaceSite_wmp *ips = nullptr;
        HRESULT ihr;
        { tt::AppCall app; ihr = next->QueryInterface(IID_IOleInPlaceSite_, (void **)&ips); }
        if (ihr >= 0 && ips) {
            if (tt_probe_com_slots(ips, { 3 })) {
                HWND w = nullptr;
                tt::AppCall app;
                (void)ips->GetWindow(&w);
            }
            tt::com_release_safe(ips);
        }
        WindowsMediaPlayerImpl::query_site_usermode(next);
    }
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::GetClientSite(tt::IUnknown **site)
{
    if (!site || !tt_mem_writable(site, sizeof(*site))) return E_POINTER;
    std::shared_ptr<tt::IUnknown> cur;
    pthread_mutex_lock(&owner_->lock_);
    cur = owner_->client_site_;
    pthread_mutex_unlock(&owner_->lock_);
    *site = cur.get();
    if (!cur) return E_FAIL;
    tt::com_addref_safe(cur.get());
    return S_OK;
}
struct OLEVERB_wmp { LONG lVerb; WCHAR *lpszVerbName; DWORD fuFlags; DWORD grfAttribs; };
struct IEnumOLEVERB_wmp : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, OLEVERB_wmp *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumOLEVERB_wmp **ppenum) = 0;
};
class WmpEnumOleVerb final : public tt::Com<WmpEnumOleVerb, IEnumOLEVERB_wmp> {
    size_t idx_;
public:
    explicit WmpEnumOleVerb(size_t start = 0) : idx_(start) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        static const GUID kIID_IEnumOLEVERB = { 0x00000104, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown || g == kIID_IEnumOLEVERB) { AddRef(); *out = static_cast<IEnumOLEVERB_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG celt, OLEVERB_wmp *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt == 0) return S_OK;
        if (!rgelt || celt > SIZE_MAX / sizeof(*rgelt) || !tt_mem_writable(rgelt, (size_t)celt * sizeof(*rgelt))) return E_POINTER;
        struct VerbDef { LONG verb; const char16_t *name; DWORD flags; DWORD attribs; };
        static const VerbDef k_verbs[5] = {
            { 0, u"Primary", 0, 2 /* OLEVERBATTRIB_ONCONTAINERMENU */ },
            { -1, u"Show", 0, 0 },
            { -5, u"InPlaceActivate", 0, 0 },
            { -4, u"UIActivate", 0, 0 },
            { -3, u"Hide", 0, 0 }
        };
        ULONG got = 0;
        size_t start_idx = idx_;
        while (got < celt && idx_ < 5) {
            WCHAR *nm = co_dup_u16(k_verbs[idx_].name);
            if (!nm) {
                for (ULONG j = 0; j < got; ++j) tt_CoTaskMemFree(rgelt[j].lpszVerbName);
                memset(rgelt, 0, (size_t)celt * sizeof(*rgelt));
                idx_ = start_idx;
                return E_OUTOFMEMORY;
            }
            rgelt[got].lVerb = k_verbs[idx_].verb;
            rgelt[got].lpszVerbName = nm;
            rgelt[got].fuFlags = k_verbs[idx_].flags;
            rgelt[got].grfAttribs = k_verbs[idx_].attribs;
            ++idx_;
            ++got;
        }
        if (pceltFetched) *pceltFetched = got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = 5 - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = 5;
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumOLEVERB_wmp **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) WmpEnumOleVerb(idx_);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
};

struct FORMATETC_wmp { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STATDATA_wmp { FORMATETC_wmp formatetc; DWORD advf; tt::IUnknown *pAdvSink; DWORD dwConnection; };
struct IEnumSTATDATA_wmp : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, STATDATA_wmp *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATDATA_wmp **ppenum) = 0;
};
class WmpEnumStatData final : public tt::Com<WmpEnumStatData, IEnumSTATDATA_wmp> {
    std::vector<WindowsMediaPlayerImpl::WmpAdviseEntry> items_;
    size_t idx_;
public:
    WmpEnumStatData(std::vector<WindowsMediaPlayerImpl::WmpAdviseEntry> items, size_t start = 0) : items_(std::move(items)), idx_(start) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        static const GUID kIID_IEnumSTATDATA = { 0x00000105, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown || g == kIID_IEnumSTATDATA) { AddRef(); *out = static_cast<IEnumSTATDATA_wmp *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG celt, STATDATA_wmp *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt == 0) return S_OK;
        if (!rgelt || celt > SIZE_MAX / sizeof(*rgelt) || !tt_mem_writable(rgelt, (size_t)celt * sizeof(*rgelt))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *x) { static_cast<WmpEnumStatData *>(x)->Release(); });
        size_t rem = items_.size() - idx_;
        ULONG want = (ULONG)std::min<size_t>(celt, rem);
        STATDATA_wmp stack_buf[16];
        STATDATA_wmp *staged = stack_buf;
        if (want > 16) {
            staged = (STATDATA_wmp *)malloc((size_t)want * sizeof(STATDATA_wmp));
            if (!staged) return E_OUTOFMEMORY;
            refs.hold(staged, free);
        }
        ULONG got = 0;
        while (got < want) {
            const auto &entry = items_[idx_ + got];
            STATDATA_wmp sd{};
            sd.dwConnection = entry.cookie;
            sd.pAdvSink = entry.sink.get();
            if (sd.pAdvSink) {
                if (tt::com_addref_safe(sd.pAdvSink))
                    refs.hold(sd.pAdvSink, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                else sd.pAdvSink = nullptr;
            }
            staged[got++] = sd;
        }
        if (got && !tt_poke_copy(rgelt, staged, (size_t)got * sizeof(STATDATA_wmp))) return E_POINTER;
        if (pceltFetched && !tt_poke_copy(pceltFetched, &got, sizeof(got))) return E_POINTER;
        for (ULONG i = 0; i < got; ++i) if (staged[i].pAdvSink) refs.give(staged[i].pAdvSink);
        idx_ += got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATDATA_wmp **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) WmpEnumStatData(items_, idx_);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
};

HRESULT WINAPI WmpOleObjectTearOff::SetMoniker(DWORD, void *pmk)
{
    if (pmk && !tt_probe_com_iface(pmk, 3, true)) return E_POINTER;
    tt::CallRefs refs;
    owner_->AddRef();
    refs.hold(owner_, [](void *x) { static_cast<WindowsMediaPlayerImpl *>(x)->Release(); });
    std::shared_ptr<tt::IUnknown> next = make_com_shared(static_cast<tt::IUnknown *>(pmk));
    std::shared_ptr<tt::IUnknown> old;
    pthread_mutex_lock(&owner_->lock_);
    old.swap(owner_->moniker_);
    owner_->moniker_ = std::move(next);
    pthread_mutex_unlock(&owner_->lock_);
    old.reset();
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::GetMoniker(DWORD, DWORD, void **o)
{
    if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER;
    *o = nullptr;
    tt::CallRefs refs;
    owner_->AddRef();
    refs.hold(owner_, [](void *x) { static_cast<WindowsMediaPlayerImpl *>(x)->Release(); });
    std::shared_ptr<tt::IUnknown> cur;
    pthread_mutex_lock(&owner_->lock_);
    cur = owner_->moniker_;
    pthread_mutex_unlock(&owner_->lock_);
    if (!cur) return (HRESULT)0x800401E3u /* MK_E_UNAVAILABLE */;
    tt::IUnknown *raw = cur.get();
    auto *held = new (std::nothrow) std::shared_ptr<tt::IUnknown>(std::move(cur));
    if (!held) return E_OUTOFMEMORY;
    refs.hold(held, [](void *x) { delete static_cast<std::shared_ptr<tt::IUnknown> *>(x); });
    if (!tt::com_addref_safe(raw)) return E_POINTER;
    if (!tt_poke_copy(o, &raw, sizeof(raw))) { tt::com_release_safe(raw); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::EnumVerbs(void **o)
{
    if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER;
    *o = new (std::nothrow) WmpEnumOleVerb();
    return *o ? S_OK : E_OUTOFMEMORY;
}
HRESULT WINAPI WmpOleObjectTearOff::Advise(void *pAdvSink, DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
    *c = 0;
    if (!pAdvSink || !tt_probe_com_iface(pAdvSink, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    owner_->AddRef();
    refs.hold(owner_, [](void *x) { static_cast<WindowsMediaPlayerImpl *>(x)->Release(); });
    std::shared_ptr<tt::IUnknown> sp = make_com_shared(static_cast<tt::IUnknown *>(pAdvSink));
    pthread_mutex_lock(&owner_->lock_);
    DWORD cookie = owner_->next_advise_cookie_++;
    if (!cookie) cookie = owner_->next_advise_cookie_++;
    owner_->advises_.push_back({ cookie, std::move(sp) });
    pthread_mutex_unlock(&owner_->lock_);
    *c = cookie;
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::Unadvise(DWORD dwConnection)
{
    std::shared_ptr<tt::IUnknown> removed;
    bool found = false;
    pthread_mutex_lock(&owner_->lock_);
    for (auto it = owner_->advises_.begin(); it != owner_->advises_.end(); ++it) {
        if (it->cookie == dwConnection) {
            removed = std::move(it->sink);
            owner_->advises_.erase(it);
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&owner_->lock_);
    return found ? S_OK : (HRESULT)0x80040004u /* OLE_E_NOCONNECTION */;
}
HRESULT WINAPI WmpOleObjectTearOff::EnumAdvise(void **o)
{
    if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER;
    *o = nullptr;
    std::vector<WindowsMediaPlayerImpl::WmpAdviseEntry> snap;
    pthread_mutex_lock(&owner_->lock_);
    snap = owner_->advises_;
    pthread_mutex_unlock(&owner_->lock_);
    *o = new (std::nothrow) WmpEnumStatData(std::move(snap));
    return *o ? S_OK : E_OUTOFMEMORY;
}
HRESULT WINAPI WmpOleObjectTearOff::Close(DWORD)
{
    std::shared_ptr<tt::IUnknown> site;
    bool was_active = false;
    pthread_mutex_lock(&owner_->lock_);
    site = owner_->client_site_;
    was_active = owner_->in_place_active_;
    pthread_mutex_unlock(&owner_->lock_);
    if (was_active && site && tt_probe_com_iface(site.get(), 3, true)) {
        IOleClientSite_wmp *cs = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = site->QueryInterface(IID_IOleClientSite_, (void **)&cs); }
        if (qhr >= 0 && cs) {
            if (tt_probe_com_slots(cs, { 7 })) { tt::AppCall app; (void)cs->OnShowWindow(FALSE); }
            tt::com_release_safe(cs);
        }
    }
    (void)owner_->inplace_.InPlaceDeactivate();
    return owner_->close();
}
HRESULT WINAPI WmpOleObjectTearOff::DoVerb(LONG verb, void *, void *active_site, LONG, HWND parent, const void *pos_void)
{
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    auto fn_sw = (sw_t)tt_builtin_lookup("user32", "ShowWindow");
    if (verb == -3 /* OLEIVERB_HIDE */) {
        pthread_mutex_lock(&owner_->lock_);
        HWND h = owner_->hwnd_;
        pthread_mutex_unlock(&owner_->lock_);
        if (h && fn_sw) fn_sw(h, 0 /* SW_HIDE */);
        return S_OK;
    }
    if (verb == -5 /* OLEIVERB_INPLACEACTIVATE */ || verb == -1 /* OLEIVERB_SHOW */ || verb == 0) {
        std::shared_ptr<tt::IUnknown> site;
        HWND cur_hwnd = nullptr;
        pthread_mutex_lock(&owner_->lock_);
        site = owner_->client_site_;
        cur_hwnd = owner_->hwnd_;
        pthread_mutex_unlock(&owner_->lock_);
        if (cur_hwnd) {
            if (fn_sw) fn_sw(cur_hwnd, 5 /* SW_SHOW */);
            if (verb == -1 /* OLEIVERB_SHOW */) {
                tt::IUnknown *cs_unk = site ? site.get() : (tt::IUnknown *)active_site;
                if (cs_unk && tt_probe_com_iface(cs_unk, 3, true)) {
                    IOleInPlaceSite_wmp *ips = nullptr;
                    HRESULT ihr;
                    { tt::AppCall app; ihr = cs_unk->QueryInterface(IID_IOleInPlaceSite_, (void **)&ips); }
                    if (ihr >= 0 && ips) {
                        if (tt_probe_com_slots(ips, { 8 })) {
                            void *frame = nullptr, *doc = nullptr;
                            RECT prc{}, crc{};
                            struct { UINT cb; BOOL fMDIApp; HWND hwndFrame; HANDLE haccel; UINT cAccelEntries; } fi{};
                            fi.cb = sizeof(fi);
                            HRESULT whr;
                            { tt::AppCall app; whr = ips->GetWindowContext(&frame, &doc, &prc, &crc, &fi); }
                            if (whr >= 0) {
                                tt::com_release_safe(static_cast<tt::IUnknown *>(frame));
                                tt::com_release_safe(static_cast<tt::IUnknown *>(doc));
                            }
                        }
                        tt::com_release_safe(ips);
                    }
                    IOleClientSite_wmp *cs = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = cs_unk->QueryInterface(IID_IOleClientSite_, (void **)&cs); }
                    if (chr >= 0 && cs) {
                        if (tt_probe_com_slots(cs, { 6 })) { tt::AppCall app; (void)cs->ShowObject(); }
                        tt::com_release_safe(cs);
                    }
                }
            }
            return S_OK;
        }
        tt::IUnknown *cs_unk = site ? site.get() : (tt::IUnknown *)active_site;
        RECT pos_rc{ 0, 0, 192, 192 };
        if (pos_void && tt_mem_readable(pos_void, sizeof(RECT))) memcpy(&pos_rc, pos_void, sizeof(RECT));
        if (cs_unk && tt_probe_com_iface(cs_unk, 3, true)) {
            IOleInPlaceSiteWindowless_wmp *ipsw = nullptr;
            IOleInPlaceSiteEx_wmp *ipse = nullptr;
            IOleInPlaceSite_wmp *ips = nullptr;
            IOleInPlaceSite_wmp *base_ips = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = cs_unk->QueryInterface(IID_IOleInPlaceSiteWindowless_, (void **)&ipsw); }
            if (qhr >= 0 && ipsw) {
                base_ips = ipsw;
            } else {
                { tt::AppCall app; qhr = cs_unk->QueryInterface(IID_IOleInPlaceSiteEx_, (void **)&ipse); }
                if (qhr >= 0 && ipse) {
                    base_ips = ipse;
                } else {
                    { tt::AppCall app; qhr = cs_unk->QueryInterface(IID_IOleInPlaceSite_, (void **)&ips); }
                    if (qhr >= 0 && ips) base_ips = ips;
                }
            }
            if (base_ips) {
                if (tt_probe_com_slots(base_ips, { 3 })) {
                    HWND site_parent = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = base_ips->GetWindow(&site_parent); }
                    if (ghr == S_OK && site_parent) parent = site_parent;
                }
                if (ipsw) {
                    if (tt_probe_com_slots(ipsw, { 18 })) { tt::AppCall app; (void)ipsw->CanWindowlessActivate(); }
                    if (tt_probe_com_slots(ipsw, { 15 })) {
                        BOOL no_redraw = FALSE;
                        tt::AppCall app;
                        (void)ipsw->OnInPlaceActivateEx(&no_redraw, 0);
                    }
                } else if (ipse) {
                    if (tt_probe_com_slots(ipse, { 15 })) {
                        BOOL no_redraw = FALSE;
                        tt::AppCall app;
                        (void)ipse->OnInPlaceActivateEx(&no_redraw, 0);
                    }
                } else {
                    if (tt_probe_com_slots(ips, { 5 })) { tt::AppCall app; (void)ips->CanInPlaceActivate(); }
                    if (tt_probe_com_slots(ips, { 6 })) { tt::AppCall app; (void)ips->OnInPlaceActivate(); }
                }
                if (tt_probe_com_slots(base_ips, { 8 })) {
                    void *frame = nullptr, *doc = nullptr;
                    RECT clip_rc{};
                    struct { UINT cb; BOOL fMDIApp; HWND hwndFrame; HANDLE haccel; UINT cAccelEntries; } fi{};
                    fi.cb = sizeof(fi);
                    HRESULT whr;
                    { tt::AppCall app; whr = base_ips->GetWindowContext(&frame, &doc, &pos_rc, &clip_rc, &fi); }
                    if (whr >= 0) {
                        tt::com_release_safe(static_cast<tt::IUnknown *>(frame));
                        tt::com_release_safe(static_cast<tt::IUnknown *>(doc));
                    }
                }
                tt::com_release_safe(base_ips);
            }
            IOleClientSite_wmp *cs = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = cs_unk->QueryInterface(IID_IOleClientSite_, (void **)&cs); }
            if (chr >= 0 && cs) {
                if (tt_probe_com_slots(cs, { 6 })) { tt::AppCall app; (void)cs->ShowObject(); }
                tt::com_release_safe(cs);
            }
        }
        HWND h = wmp_create_host_window(parent, pos_rc);
        HWND dup_h = nullptr, show_h = nullptr;
        pthread_mutex_lock(&owner_->lock_);
        if (owner_->hwnd_) {
            dup_h = h;
            show_h = owner_->hwnd_;
        } else {
            owner_->hwnd_ = h;
            owner_->in_place_active_ = (h != nullptr);
        }
        pthread_mutex_unlock(&owner_->lock_);
        if (dup_h) {
            typedef BOOL (WINAPI *dw_t)(HWND);
            auto fn_dw = (dw_t)tt_builtin_lookup("user32", "DestroyWindow");
            if (fn_dw) fn_dw(dup_h);
            if (show_h && fn_sw) fn_sw(show_h, 5 /* SW_SHOW */);
        }
        return S_OK;
    }
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::SetExtent(DWORD dwDrawAspect, void *psizel)
{
    if (!psizel || !tt_mem_readable(psizel, sizeof(SIZE))) return E_POINTER;
    if (dwDrawAspect != 1 /* DVASPECT_CONTENT */) return DV_E_DVASPECT_;
    SIZE sz{};
    memcpy(&sz, psizel, sizeof(SIZE));
    pthread_mutex_lock(&owner_->lock_);
    owner_->extent_ = sz;
    pthread_mutex_unlock(&owner_->lock_);
    return S_OK;
}
HRESULT WINAPI WmpOleObjectTearOff::GetExtent(DWORD dwDrawAspect, void *psizel)
{
    if (!psizel || !tt_mem_writable(psizel, sizeof(SIZE))) return E_POINTER;
    if (dwDrawAspect != 1 /* DVASPECT_CONTENT */) return E_FAIL;
    pthread_mutex_lock(&owner_->lock_);
    SIZE sz = owner_->extent_;
    pthread_mutex_unlock(&owner_->lock_);
    memcpy(psizel, &sz, sizeof(SIZE));
    return S_OK;
}

HRESULT WINAPI WmpPersistTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI WmpPersistTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI WmpPersistTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI WmpPersistTearOff::InitNew()
{
    std::shared_ptr<tt::IUnknown> site;
    pthread_mutex_lock(&owner_->lock_);
    site = owner_->client_site_;
    pthread_mutex_unlock(&owner_->lock_);
    if (!site) return E_FAIL;
    if (tt_probe_com_iface(site.get(), 3, true)) {
        IOleInPlaceSite_wmp *ips = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = site->QueryInterface(IID_IOleInPlaceSite_, (void **)&ips); }
        if (qhr >= 0 && ips) {
            if (tt_probe_com_slots(ips, { 3 })) {
                HWND hw = nullptr;
                tt::AppCall app;
                (void)ips->GetWindow(&hw);
            }
            tt::com_release_safe(ips);
        }
    }
    return S_OK;
}

/* ================================================================== COM Class Factories (all 44) */

template <class T>
static HRESULT create_simple(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    T *obj = new (std::nothrow) T();
    return tt::finish_agg(obj, outer, g, out);
}

static HRESULT create_category(const GUID &cat_clsid, tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) DevCategoryObject(cat_clsid);
    return tt::finish_agg(obj, outer, g, out);
}

static HRESULT create_transform(const GUID &clsid, const GUID &in_maj, const GUID &out_maj, const GUID &out_sub,
                                int nout, ULONG misc, const WCHAR *in_nm, const WCHAR *out0, const WCHAR *out1,
                                const WCHAR *in_id, const WCHAR *out_id0,
                                tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *f = new (std::nothrow) TransformFilter(clsid, in_maj, out_maj, out_sub, nout, misc, in_nm, out0, out1, in_id, out_id0);
    return tt::finish_agg(f, outer, g, out);
}

/* amstream (5) */
static HRESULT create_AMAudioData(tt::IUnknown *outer, const GUID &iid, void **out)        { return create_simple<AMAudioDataImpl>(outer, iid, out); }
static HRESULT create_AMAudioStream(tt::IUnknown *outer, const GUID &iid, void **out)      { return create_simple<AMAudioStreamImpl>(outer, iid, out); }
static HRESULT create_AMDirectDrawStream(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<AMDirectDrawStreamImpl>(outer, iid, out); }
static HRESULT create_AMMultiMediaStream(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<AMMultiMediaStreamImpl>(outer, iid, out); }
static HRESULT create_MediaStreamFilter(tt::IUnknown *outer, const GUID &iid, void **out)  { return create_simple<MediaStreamFilterImpl>(outer, iid, out); }

/* devenum (10) */
static HRESULT create_SystemDeviceEnum(tt::IUnknown *outer, const GUID &iid, void **out)         { return create_simple<SystemDeviceEnumImpl>(outer, iid, out); }
static HRESULT create_DeviceMoniker(tt::IUnknown *outer, const GUID &iid, void **out)            { return create_simple<DeviceMonikerImpl>(outer, iid, out); }
static HRESULT create_ActiveMovieCategories(tt::IUnknown *outer, const GUID &iid, void **out)    { return create_category(CLSID_ActiveMovieCategories, outer, iid, out); }
static HRESULT create_AudioCompressorCategory(tt::IUnknown *outer, const GUID &iid, void **out)  { return create_category(CLSID_AudioCompressorCategory, outer, iid, out); }
static HRESULT create_AudioInputDeviceCategory(tt::IUnknown *outer, const GUID &iid, void **out) { return create_category(CLSID_AudioInputDeviceCategory, outer, iid, out); }
static HRESULT create_AudioRendererCategory(tt::IUnknown *outer, const GUID &iid, void **out)    { return create_category(CLSID_AudioRendererCategory, outer, iid, out); }
static HRESULT create_LegacyAmFilterCategory(tt::IUnknown *outer, const GUID &iid, void **out)   { return create_category(CLSID_LegacyAmFilterCategory, outer, iid, out); }
static HRESULT create_MidiRendererCategory(tt::IUnknown *outer, const GUID &iid, void **out)     { return create_category(CLSID_MidiRendererCategory, outer, iid, out); }
static HRESULT create_VideoCompressorCategory(tt::IUnknown *outer, const GUID &iid, void **out)  { return create_category(CLSID_VideoCompressorCategory, outer, iid, out); }
static HRESULT create_VideoInputDeviceCategory(tt::IUnknown *outer, const GUID &iid, void **out) { return create_category(CLSID_VideoInputDeviceCategory, outer, iid, out); }

/* quartz (12) */
static HRESULT create_ACMWrapper(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_ACMWrapper, MEDIATYPE_Audio, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, 1, 0, DSW("Input"), DSW("Output"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_AVIDec(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_AVIDec, MEDIATYPE_Video, MEDIATYPE_Video, GUID_NULL_, 1, 0, DSW("XForm In"), DSW("XForm Out"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_AllocPresenter(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<AllocPresenterImpl>(outer, iid, out); }
static HRESULT create_AviSplitter(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) PullSplitterFilter(CLSID_AviSplitter, PullSplitterFilter::SPLIT_AVI);
    if (!obj || !obj->in_) { delete obj; return E_OUTOFMEMORY; }
    return tt::finish_agg(obj, outer, g, out);
}
static HRESULT create_CMpegAudioCodec(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_CMpegAudioCodec, MEDIATYPE_Audio, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, 1, 0, DSW("XForm In"), DSW("XForm Out"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_CMpegVideoCodec(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_CMpegVideoCodec, MEDIATYPE_Video, MEDIATYPE_Video, GUID_NULL_, 1, 0, DSW("Input"), DSW("Output"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_Colour(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_Colour, MEDIATYPE_Video, MEDIATYPE_Video, GUID_NULL_, 1, 0, DSW("Input"), DSW("XForm Out"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_FilterMapper(tt::IUnknown *outer, const GUID &iid, void **out)    { return create_simple<FilterMapper2Impl>(outer, iid, out); }
static HRESULT create_FilterMapper2(tt::IUnknown *outer, const GUID &iid, void **out)   { return create_simple<FilterMapper2Impl>(outer, iid, out); }
static HRESULT create_MPEG1Splitter(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) PullSplitterFilter(CLSID_MPEG1Splitter, PullSplitterFilter::SPLIT_MPEG1);
    if (!obj || !obj->in_) { delete obj; return E_OUTOFMEMORY; }
    return tt::finish_agg(obj, outer, g, out);
}
static HRESULT create_SeekingPassThru(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<SeekingPassThruImpl>(outer, iid, out); }
static HRESULT create_WAVEParser(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) PullSplitterFilter(CLSID_WAVEParser, PullSplitterFilter::SPLIT_WAVE);
    if (!obj || !obj->in_) { delete obj; return E_OUTOFMEMORY; }
    return tt::finish_agg(obj, outer, g, out);
}

/* qcap (8) */
static HRESULT create_AVICo(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_AVICo, MEDIATYPE_Video, MEDIATYPE_Video, GUID_NULL_, 1, 0, DSW("Input"), DSW("Output"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}
static HRESULT create_AudioRecord(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_AudioRecord, GUID_NULL_, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, 1, 2 /* IS_SOURCE */, nullptr, DSW("Capture"), nullptr, nullptr, nullptr, outer, iid, out);
}
static HRESULT create_AviDest(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) AviDestFilter();
    if (!obj || !obj->pins_ok()) { delete obj; return E_OUTOFMEMORY; }
    return tt::finish_agg(obj, outer, g, out);
}
static HRESULT create_CaptureGraphBuilder(tt::IUnknown *outer, const GUID &iid, void **out)  { return create_simple<CaptureGraphBuilder2Impl>(outer, iid, out); }
static HRESULT create_CaptureGraphBuilder2(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<CaptureGraphBuilder2Impl>(outer, iid, out); }
static HRESULT create_FileWriter(tt::IUnknown *outer, const GUID &iid, void **out)           { return create_simple<FileWriterFilter>(outer, iid, out); }
static HRESULT create_SmartTee(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_SmartTee, GUID_NULL_, GUID_NULL_, GUID_NULL_, 2, 0, DSW("Input"), DSW("Capture"), DSW("Preview"), nullptr, nullptr, outer, iid, out);
}
static HRESULT create_VfwCapture(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_VfwCapture, GUID_NULL_, MEDIATYPE_Video, MEDIASUBTYPE_RGB24, 1, 2 /* IS_SOURCE */, nullptr, DSW("Capture"), nullptr, nullptr, nullptr, outer, iid, out);
}

/* qasf (2) */
static HRESULT create_DMOWrapperFilter(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    /* Windows DMOWrapperFilter pretends to support aggregation for IID_IUnknown but does not delegate to outer. */
    auto *obj = new (std::nothrow) DmoWrapperFilter();
    return tt::finish_agg(obj, nullptr, g, out);
}
static HRESULT create_WMAsfReader(tt::IUnknown *outer, const GUID &iid, void **out)      { return create_simple<WMAsfReaderFilter>(outer, iid, out); }

/* qdvd (2) */
static HRESULT create_DVDNavigator(tt::IUnknown *outer, const GUID &iid, void **out)
{
    GUID g{};
    if (!probe_qi_args(iid, out, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    auto *obj = new (std::nothrow) DVDNavigatorFilter();
    if (!obj || !obj->pins_ok()) { delete obj; return E_OUTOFMEMORY; }
    return tt::finish_agg(obj, outer, g, out);
}
static HRESULT create_DvdGraphBuilder(tt::IUnknown *outer, const GUID &iid, void **out)  { return create_simple<DvdGraphBuilderImpl>(outer, iid, out); }

/* qedit (2) */
static HRESULT create_AMTimeline(tt::IUnknown *outer, const GUID &iid, void **out)       { return create_simple<AMTimelineImpl>(outer, iid, out); }
static HRESULT create_MediaDet(tt::IUnknown *outer, const GUID &iid, void **out)         { return create_simple<MediaDetImpl>(outer, iid, out); }

/* l3codecx.ax (1) */
static HRESULT create_MPEGLayer3Decoder(tt::IUnknown *outer, const GUID &iid, void **out)
{
    return create_transform(CLSID_MPEGLayer3Decoder, MEDIATYPE_Audio, MEDIATYPE_Audio, MEDIASUBTYPE_PCM, 1, 0, DSW("XForm In"), DSW("XForm Out"), nullptr, DSW("In"), DSW("Out"), outer, iid, out);
}

/* vidreszr (1) */
extern "C" HRESULT tt_mf_create_resizer_dmo(tt::IUnknown *outer, const GUID &iid, void **out);
static HRESULT create_CResizerDMO(tt::IUnknown *outer, const GUID &iid, void **out)
{
    HRESULT hr = tt_mf_create_resizer_dmo(outer, iid, out);
    if (hr != (HRESULT)0x80040154) return hr;
    return create_simple<CResizerDMOImpl>(outer, iid, out);
}

/* wmp (1) */
static HRESULT create_WindowsMediaPlayer(tt::IUnknown *outer, const GUID &iid, void **out) { return create_simple<WindowsMediaPlayerImpl>(outer, iid, out); }

/* Per-DLL IClassFactory implementation */
class DirectShowClassFactory final : public tt::Com<DirectShowClassFactory, ttcom::IClassFactory> {
public:
    tt_com_agg_factory create_;
    explicit DirectShowClassFactory(tt_com_agg_factory fn) : create_(fn) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IClassFactory) {
            AddRef();
            *out = static_cast<ttcom::IClassFactory *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        GUID g{};
        if (!probe_qi_args(iid, out, &g)) return E_POINTER;
        if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
        return create_(outer, g, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

struct DllClassEntry {
    const GUID *clsid;
    tt_com_agg_factory create;
};

static HRESULT dll_gco_from_table(const DllClassEntry *tbl, size_t n, const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !tt_mem_readable(clsid, sizeof(GUID)) || !iid || !tt_mem_readable(iid, sizeof(GUID)))
        return E_POINTER;
    GUID c{}, riid{};
    memcpy(&c, clsid, sizeof(GUID));
    memcpy(&riid, iid, sizeof(GUID));
    for (size_t i = 0; i < n; ++i) {
        if (*tbl[i].clsid == c) {
            auto *cf = new (std::nothrow) DirectShowClassFactory(tbl[i].create);
            if (!cf) return E_OUTOFMEMORY;
            HRESULT hr = cf->QueryInterface(riid, out);
            cf->Release();
            return hr;
        }
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

} // namespace tt_dshow_ext

/* ================================================================== TT_COM_CLASS_AGG Registrations (all 44) */

using namespace tt_dshow_ext;

/* amstream (5) */
TT_COM_CLASS_AGG(AMAudioData,            CLSID_AMAudioData,            create_AMAudioData)
TT_COM_CLASS_AGG(AMAudioStream,          CLSID_AMAudioStream,          create_AMAudioStream)
TT_COM_CLASS_AGG(AMDirectDrawStream,     CLSID_AMDirectDrawStream,     create_AMDirectDrawStream)
TT_COM_CLASS_AGG(AMMultiMediaStream,     CLSID_AMMultiMediaStream,     create_AMMultiMediaStream)
TT_COM_CLASS_AGG(MediaStreamFilter,      CLSID_MediaStreamFilter,      create_MediaStreamFilter)

/* devenum (10) */
TT_COM_CLASS_AGG(ActiveMovieCategories,    CLSID_ActiveMovieCategories,    create_ActiveMovieCategories)
TT_COM_CLASS_AGG(AudioCompressorCategory,  CLSID_AudioCompressorCategory,  create_AudioCompressorCategory)
TT_COM_CLASS_AGG(AudioInputDeviceCategory, CLSID_AudioInputDeviceCategory, create_AudioInputDeviceCategory)
TT_COM_CLASS_AGG(AudioRendererCategory,    CLSID_AudioRendererCategory,    create_AudioRendererCategory)
TT_COM_CLASS_AGG(DeviceMoniker,            CLSID_DeviceMoniker,            create_DeviceMoniker)
TT_COM_CLASS_AGG(LegacyAmFilterCategory,   CLSID_LegacyAmFilterCategory,   create_LegacyAmFilterCategory)
TT_COM_CLASS_AGG(MidiRendererCategory,     CLSID_MidiRendererCategory,     create_MidiRendererCategory)
TT_COM_CLASS_AGG(SystemDeviceEnum,         CLSID_SystemDeviceEnum,         create_SystemDeviceEnum)
TT_COM_CLASS_AGG(VideoCompressorCategory,  CLSID_VideoCompressorCategory,  create_VideoCompressorCategory)
TT_COM_CLASS_AGG(VideoInputDeviceCategory, CLSID_VideoInputDeviceCategory, create_VideoInputDeviceCategory)

/* quartz (12) */
TT_COM_CLASS_AGG(ACMWrapper,             CLSID_ACMWrapper,             create_ACMWrapper)
TT_COM_CLASS_AGG(AVIDec,                 CLSID_AVIDec,                 create_AVIDec)
TT_COM_CLASS_AGG(AllocPresenter,         CLSID_AllocPresenter,         create_AllocPresenter)
TT_COM_CLASS_AGG(AviSplitter,            CLSID_AviSplitter,            create_AviSplitter)
TT_COM_CLASS_AGG(CMpegAudioCodec,        CLSID_CMpegAudioCodec,        create_CMpegAudioCodec)
TT_COM_CLASS_AGG(CMpegVideoCodec,        CLSID_CMpegVideoCodec,        create_CMpegVideoCodec)
TT_COM_CLASS_AGG(Colour,                 CLSID_Colour,                 create_Colour)
TT_COM_CLASS_AGG(FilterMapper,           CLSID_FilterMapper,           create_FilterMapper)
TT_COM_CLASS_AGG(FilterMapper2,          CLSID_FilterMapper2,          create_FilterMapper2)
TT_COM_CLASS_AGG(MPEG1Splitter,          CLSID_MPEG1Splitter,          create_MPEG1Splitter)
TT_COM_CLASS_AGG(SeekingPassThru,        CLSID_SeekingPassThru,        create_SeekingPassThru)
TT_COM_CLASS_AGG(WAVEParser,             CLSID_WAVEParser,             create_WAVEParser)

/* qcap (8) */
TT_COM_CLASS_AGG(AVICo,                  CLSID_AVICo,                  create_AVICo)
TT_COM_CLASS_AGG(AudioRecord,            CLSID_AudioRecord,            create_AudioRecord)
TT_COM_CLASS_AGG(AviDest,                CLSID_AviDest,                create_AviDest)
TT_COM_CLASS_AGG(CaptureGraphBuilder,    CLSID_CaptureGraphBuilder,    create_CaptureGraphBuilder)
TT_COM_CLASS_AGG(CaptureGraphBuilder2,   CLSID_CaptureGraphBuilder2,   create_CaptureGraphBuilder2)
TT_COM_CLASS_AGG(FileWriter,             CLSID_FileWriter,             create_FileWriter)
TT_COM_CLASS_AGG(SmartTee,               CLSID_SmartTee,               create_SmartTee)
TT_COM_CLASS_AGG(VfwCapture,             CLSID_VfwCapture,             create_VfwCapture)

/* qasf (2) */
TT_COM_CLASS_AGG(DMOWrapperFilter,       CLSID_DMOWrapperFilter,       create_DMOWrapperFilter)
TT_COM_CLASS_AGG(WMAsfReader,            CLSID_WMAsfReader,            create_WMAsfReader)

/* qdvd (2) */
TT_COM_CLASS_AGG(DVDNavigator,           CLSID_DVDNavigator,           create_DVDNavigator)
TT_COM_CLASS_AGG(DvdGraphBuilder,        CLSID_DvdGraphBuilder,        create_DvdGraphBuilder)

/* qedit (2) */
TT_COM_CLASS_AGG(AMTimeline,             CLSID_AMTimeline,             create_AMTimeline)
TT_COM_CLASS_AGG(MediaDet,               CLSID_MediaDet,               create_MediaDet)

/* l3codecx.ax (1) */
TT_COM_CLASS_AGG(MPEGLayer3Decoder,      CLSID_MPEGLayer3Decoder,      create_MPEGLayer3Decoder)

/* vidreszr (1) */
TT_COM_CLASS_AGG(CResizerDMO,            CLSID_CResizerDMO,            create_CResizerDMO)

/* wmp (1) */
TT_COM_CLASS_AGG(WindowsMediaPlayer,     CLSID_WindowsMediaPlayer,     create_WindowsMediaPlayer)
extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void dshow_wmp_progids(void)
{
    tt_com_register_progid("WMPlayer.OCX", &CLSID_WindowsMediaPlayer);
    tt_com_register_progid("WMPlayer.OCX.7", &CLSID_WindowsMediaPlayer);
}

/* ================================================================== Per-DLL COM Entry Points */

static WINAPI HRESULT tt_dsext_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_dsext_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_dsext_DllUnregisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_amstream_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_AMAudioData,        create_AMAudioData },
        { &CLSID_AMAudioStream,      create_AMAudioStream },
        { &CLSID_AMDirectDrawStream, create_AMDirectDrawStream },
        { &CLSID_AMMultiMediaStream, create_AMMultiMediaStream },
        { &CLSID_MediaStreamFilter,  create_MediaStreamFilter },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_devenum_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_ActiveMovieCategories,    create_ActiveMovieCategories },
        { &CLSID_AudioCompressorCategory,  create_AudioCompressorCategory },
        { &CLSID_AudioInputDeviceCategory, create_AudioInputDeviceCategory },
        { &CLSID_AudioRendererCategory,    create_AudioRendererCategory },
        { &CLSID_DeviceMoniker,            create_DeviceMoniker },
        { &CLSID_LegacyAmFilterCategory,   create_LegacyAmFilterCategory },
        { &CLSID_MidiRendererCategory,     create_MidiRendererCategory },
        { &CLSID_SystemDeviceEnum,         create_SystemDeviceEnum },
        { &CLSID_VideoCompressorCategory,  create_VideoCompressorCategory },
        { &CLSID_VideoInputDeviceCategory, create_VideoInputDeviceCategory },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_qcap_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_AVICo,                create_AVICo },
        { &CLSID_AudioRecord,          create_AudioRecord },
        { &CLSID_AviDest,              create_AviDest },
        { &CLSID_CaptureGraphBuilder,  create_CaptureGraphBuilder },
        { &CLSID_CaptureGraphBuilder2, create_CaptureGraphBuilder2 },
        { &CLSID_FileWriter,           create_FileWriter },
        { &CLSID_SmartTee,             create_SmartTee },
        { &CLSID_VfwCapture,           create_VfwCapture },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_qasf_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_DMOWrapperFilter, create_DMOWrapperFilter },
        { &CLSID_WMAsfReader,      create_WMAsfReader },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_qdvd_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_DVDNavigator,    create_DVDNavigator },
        { &CLSID_DvdGraphBuilder, create_DvdGraphBuilder },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_l3codecx_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_MPEGLayer3Decoder, create_MPEGLayer3Decoder },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_vidreszr_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_CResizerDMO, create_CResizerDMO },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_wmp_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const DllClassEntry tbl[] = {
        { &CLSID_WindowsMediaPlayer, create_WindowsMediaPlayer },
    };
    return dll_gco_from_table(tbl, sizeof(tbl) / sizeof(*tbl), clsid, iid, out);
}

static WINAPI HRESULT tt_ksproxy_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return dll_gco_from_table(nullptr, 0, clsid, iid, out);
}

/* ================================================================== ksproxy.ax Exports (6 + COM) */

static WINAPI HRESULT tt_KsResolveRequiredAttributes(void *DataRange, void *Attributes)
{
    if (!DataRange || !tt_mem_readable(DataRange, 4)) return E_POINTER;
    if (Attributes && !tt_mem_readable(Attributes, 8)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_KsOpenDefaultDevice(const GUID *Category, DWORD Access, HANDLE *DeviceHandle)
{
    (void)Access;
    if (!DeviceHandle || !tt_mem_writable(DeviceHandle, sizeof(*DeviceHandle))) return E_POINTER;
    *DeviceHandle = nullptr;
    if (!Category || !tt_mem_readable(Category, sizeof(GUID))) return E_POINTER;
    return hr_from_win32(2 /* ERROR_FILE_NOT_FOUND */);
}

static WINAPI HRESULT tt_KsSynchronousDeviceControl(HANDLE Handle, ULONG IoControl, void *InBuffer, ULONG InLength,
                                                    void *OutBuffer, ULONG OutLength, ULONG *BytesReturned)
{
    if (BytesReturned) {
        if (!tt_mem_writable(BytesReturned, sizeof(*BytesReturned))) return E_POINTER;
        *BytesReturned = 0;
    }
    if (!Handle || Handle == INVALID_HANDLE_VALUE) return E_HANDLE_;
    if (InLength > 0 && (!InBuffer || !tt_mem_readable(InBuffer, InLength))) return E_POINTER;
    if (OutLength > 0 && (!OutBuffer || !tt_mem_writable(OutBuffer, OutLength))) return E_POINTER;
    typedef BOOL (WINAPI *dio_t)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
    typedef DWORD (WINAPI *gle_t)(void);
    auto dio = (dio_t)tt_builtin_lookup("kernel32", "DeviceIoControl");
    auto gle = (gle_t)tt_builtin_lookup("kernel32", "GetLastError");
    if (!dio) return E_NOTIMPL;
    DWORD br = 0;
    if (dio(Handle, IoControl, InBuffer, InLength, OutBuffer, OutLength, &br, nullptr)) {
        if (BytesReturned) *BytesReturned = br;
        return S_OK;
    }
    DWORD err = gle ? gle() : 1 /* ERROR_INVALID_FUNCTION */;
    return hr_from_win32(err ? err : 1);
}

static WINAPI HRESULT tt_KsGetMultiplePinFactoryItems(HANDLE FilterHandle, ULONG PinFactoryId, ULONG PropertyId, void **Items)
{
    (void)PinFactoryId; (void)PropertyId;
    if (!Items || !tt_mem_writable(Items, sizeof(*Items))) return E_POINTER;
    *Items = nullptr;
    if (!FilterHandle || FilterHandle == INVALID_HANDLE_VALUE) return E_HANDLE_;
    return E_PROP_ID_UNSUPPORTED_;
}

static WINAPI HRESULT tt_KsGetMediaTypeCount(HANDLE FilterHandle, ULONG PinFactoryId, ULONG *MediaTypeCount)
{
    (void)PinFactoryId;
    if (!MediaTypeCount || !tt_mem_writable(MediaTypeCount, sizeof(*MediaTypeCount))) return E_POINTER;
    *MediaTypeCount = 0;
    if (!FilterHandle || FilterHandle == INVALID_HANDLE_VALUE) return E_HANDLE_;
    return E_PROP_ID_UNSUPPORTED_;
}

static WINAPI HRESULT tt_KsGetMediaType(int Position, AM_MEDIA_TYPE *AmMediaType, HANDLE FilterHandle, ULONG PinFactoryId)
{
    (void)PinFactoryId;
    if (!AmMediaType || !tt_mem_writable(AmMediaType, sizeof(*AmMediaType))) return E_POINTER;
    memset(AmMediaType, 0, sizeof(*AmMediaType));
    if (Position < 0) return E_INVALIDARG;
    if (!FilterHandle || FilterHandle == INVALID_HANDLE_VALUE) return E_HANDLE_;
    return hr_from_win32(259 /* ERROR_NO_MORE_ITEMS */);
}

/* ================================================================== strmdll Exports (5) */

static WINAPI HRESULT tt_CreateAsfFormatSet(void *a, void **out)
{
    (void)a;
    if (out) {
        if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
    }
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_NSSecurityLibraryInit(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_SelectCrabis(void *a, void *b)
{
    /* Undocumented strmdll helper: probe read-only when non-NULL, never mutate unverified slots. */
    if (a && !tt_mem_readable(a, sizeof(void *))) return E_POINTER;
    if (b && !tt_mem_readable(b, sizeof(void *))) return E_POINTER;
    if (!a || !b) return E_NOTIMPL;
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_SelectHelper(void *a, void *b)
{
    /* Undocumented strmdll helper: probe read-only when non-NULL, never mutate unverified slots. */
    if (a && !tt_mem_readable(a, sizeof(void *))) return E_POINTER;
    if (b && !tt_mem_readable(b, sizeof(void *))) return E_POINTER;
    if (!a || !b) return E_NOTIMPL;
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_SelectMediaStream(void *a, void *b, void **out)
{
    (void)a; (void)b;
    if (out) {
        if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
    }
    return E_NOTIMPL;
}

/* ================================================================== DLL Export Tables */

#define DSEXT_COM_EXPORTS(gco_fn) \
    { "DllCanUnloadNow", (void *)tt_dsext_DllCanUnloadNow }, \
    { "DllGetClassObject", (void *)gco_fn }, \
    { "DllRegisterServer", (void *)tt_dsext_DllRegisterServer }, \
    { "DllUnregisterServer", (void *)tt_dsext_DllUnregisterServer }

TT_EXPORTS("amstream", amstream, DSEXT_COM_EXPORTS(tt_amstream_DllGetClassObject))
TT_EXPORTS("devenum", devenum_dshow, DSEXT_COM_EXPORTS(tt_devenum_DllGetClassObject))
TT_EXPORTS("qcap", qcap, DSEXT_COM_EXPORTS(tt_qcap_DllGetClassObject))
TT_EXPORTS("qasf", qasf, DSEXT_COM_EXPORTS(tt_qasf_DllGetClassObject))
TT_EXPORTS("qdvd", qdvd, DSEXT_COM_EXPORTS(tt_qdvd_DllGetClassObject))
TT_EXPORTS("l3codecx.ax", l3codecx_ax,
    { "DllGetClassObject", (void *)tt_l3codecx_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_dsext_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dsext_DllUnregisterServer })
TT_EXPORTS("vidreszr", vidreszr, DSEXT_COM_EXPORTS(tt_vidreszr_DllGetClassObject))
TT_EXPORTS("wmp", wmp, DSEXT_COM_EXPORTS(tt_wmp_DllGetClassObject))
TT_EXPORTS("ksproxy.ax", ksproxy_ax,
    DSEXT_COM_EXPORTS(tt_ksproxy_DllGetClassObject),
    TT_X(KsGetMediaType),
    TT_X(KsGetMediaTypeCount),
    TT_X(KsGetMultiplePinFactoryItems),
    TT_X(KsOpenDefaultDevice),
    TT_X(KsResolveRequiredAttributes),
    TT_X(KsSynchronousDeviceControl))
TT_EXPORTS("strmdll", strmdll,
    TT_X(CreateAsfFormatSet),
    TT_X(NSSecurityLibraryInit),
    TT_X(SelectCrabis),
    TT_X(SelectHelper),
    TT_X(SelectMediaStream))
