/*
 * p4_com_classes: All 46 remaining non-WinRT P4 COM classes across 17 isolated DLLs:
 *   - dxdiagn (1):      DxDiagProvider (IDxDiagProvider + real IDxDiagContainer system tree)
 *   - gameux (2):       GameExplorer (IGameExplorer/IGameExplorer2), GameStatistics (IGameStatisticsMgr/IGameStatistics)
 *   - wuapi (5):        AutomaticUpdates, SystemInformation, UpdateInstaller, UpdateSession, WindowsUpdateAgentInfo
 *   - msado15 (6):      Connection, Command, Parameter, Record, Recordset, Stream (real in-memory binary/text stream)
 *   - oledb32 (5):      DataLinks, MSDAINITIALIZE, OLEDB_CONVERSIONLIBRARY, OLEDB_EXTENDEDERRORINFO, OLEDB_ROWPOSITIONLIBRARY
 *   - msdasql (2):      MSDASQL, MSDASQLEnumerator
 *   - dhtmled.ocx (2):  DHTMLEdit, DHTMLSafe
 *   - msvdsp (2):       CColorControlDmo, CFrameRateConvertDmo (IMediaObject + IMFTransform)
 *   - mfwmaaec (1):     CWMAudioAEC (IMediaObject + IMFTransform)
 *   - msttsengine (1):  TTSEngineCom (ISpTTSEngine + ISpObjectWithToken)
 *   - objsel (1):       DsObjectPicker (IDsObjectPicker)
 *   - rtscom (1):       RealTimeStylus (IRealTimeStylus)
 *   - msident (1):      UserIdentityManager (IUserIdentityManager + IEnumUserIdentity + IUserIdentity)
 *   - dsuiext (1):      DisplaySpecifier (IDsDisplaySpecifier)
 *   - mmcndmgr (1):     MMCVersionInfo (IMMCVersionInfo)
 *   - sapi (12):        SpDataKey, SpFileStream, SpMMAudioEnum, SpMMAudioIn, SpMMAudioOut, SpObjectToken,
 *                       SpObjectTokenCategory, SpObjectTokenEnum, SpResourceManager, SpSharedRecognizer, SpStream, SpVoice
 *   - dx8vb (2):        D3DX8 (ID3DX8), DirectX8 (IDirectX8)
 *
 * All COM interfaces and concrete classes live inside `namespace tt_p4_com` (never anonymous
 * namespace), have no virtual destructors, use atomic reference counting, use embedded tear-offs
 * preserving canonical IUnknown identity, never hold mutexes across guest COM calls, and probe
 * all guest pointers with tt_mem_readable/tt_mem_writable/tt_safe_cstrnlen/tt_safe_cwcsnlen.
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/clock_sync.h"
#include "util/display_guid.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/filetime.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/locked_copy.h"
#include "util/guid.h"
#include "util/live_com.h"
#include "util/str_conv.h"
#include "util/disp_table.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "display.h"
#include <atomic>

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
extern bool tt_process_only_exiter(void);
#include "user.h"
#include "fingerprint.h"
#include "com.h"
#include "com_server.h"
#include "oleauto.h"
#include "oaidl.h"
#include "util/sized_read.h"
#include <pthread.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <unordered_map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
extern HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern "C" volatile int tt_process_exiting;

namespace tt_p4_com {

using tt::IUnknown;

/* ================================================================== Constants & HRESULTs */

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_  = (HRESULT)0x80040111;
static constexpr HRESULT CO_E_NOTINITIALIZED_        = (HRESULT)0x800401F0;
static constexpr HRESULT E_UNEXPECTED_               = (HRESULT)0x8000FFFF;
static constexpr HRESULT E_ACCESSDENIED_             = (HRESULT)0x80070005;
static constexpr HRESULT E_BOUNDS_                   = (HRESULT)0x8000000B;
static constexpr HRESULT DXDIAG_E_INSUFFICIENT_BUF_  = (HRESULT)0x8007007A;
static constexpr HRESULT STG_E_INVALIDFUNCTION_      = (HRESULT)0x80030001;
static constexpr HRESULT STG_E_FILENOTFOUND_         = (HRESULT)0x80030002;
static constexpr HRESULT STG_E_SEEKERROR_            = (HRESULT)0x80030019;
static constexpr HRESULT STG_E_ACCESSDENIED_         = (HRESULT)0x80030005;
static constexpr HRESULT STG_E_INVALIDPOINTER_       = (HRESULT)0x80030009;
static constexpr HRESULT DMO_E_INVALIDSTREAMINDEX_   = (HRESULT)0x80040201;
static constexpr HRESULT DMO_E_INVALIDTYPE_          = (HRESULT)0x80040202;
static constexpr HRESULT DMO_E_TYPE_NOT_SET_         = (HRESULT)0x80040203;
static constexpr HRESULT DMO_E_NOTACCEPTING_         = (HRESULT)0x80040204;
static constexpr HRESULT DMO_E_NO_MORE_ITEMS_        = (HRESULT)0x80040206;
static constexpr HRESULT MF_E_NO_MORE_TYPES_         = (HRESULT)0xC00D36B9;
static constexpr HRESULT MF_E_TRANSFORM_TYPE_NOT_SET_= (HRESULT)0xC00D6D60;
static constexpr HRESULT MF_E_TRANSFORM_NEED_MORE_INPUT_ = (HRESULT)0xC00D6D72;
static constexpr HRESULT SPERR_STREAM_CLOSED_        = (HRESULT)0x80045038;
static constexpr HRESULT SPERR_NOT_FOUND_            = (HRESULT)0x8004503A;
static constexpr HRESULT SPERR_NO_MORE_ITEMS_        = (HRESULT)0x80045039;
static constexpr HRESULT SPERR_UNINITIALIZED_        = (HRESULT)0x80045001;
static constexpr HRESULT SPERR_ALREADY_INITIALIZED_  = (HRESULT)0x80045002;
static constexpr HRESULT SPERR_UNSUPPORTED_FORMAT_   = (HRESULT)0x80045003;
static constexpr HRESULT SPERR_INVALID_REGISTRY_KEY_ = (HRESULT)0x80045040;
static constexpr HRESULT SPERR_DEVICE_BUSY_          = (HRESULT)0x80045006;
static constexpr HRESULT SP_AUDIO_STOPPED_           = (HRESULT)0x00045065;
static constexpr HRESULT E_HANDLE_                   = (HRESULT)0x80070006;
static constexpr HRESULT DISP_E_BADINDEX_            = (HRESULT)0x8002000B;
static constexpr HRESULT DB_E_BADRECORDNUM_          = (HRESULT)0x80040E42;
static constexpr HRESULT DB_E_NOTFOUND_              = (HRESULT)0x80040E19;
static constexpr HRESULT E_IDENTITY_NOT_FOUND_       = (HRESULT)0x80007114;
static constexpr HRESULT AD_ERR_OBJECTCLOSED_        = (HRESULT)0x800A0E78;
static constexpr HRESULT AD_ERR_OBJECTOPEN_          = (HRESULT)0x800A0E79;
static constexpr HRESULT AD_ERR_ILLEGALOPERATION_    = (HRESULT)0x800A0C93;
static constexpr HRESULT AD_ERR_WRITEFILE_           = (HRESULT)0x800A0BBC;
static constexpr HRESULT AD_ERR_READFILE_            = (HRESULT)0x800A0BBA;
static constexpr HRESULT AD_ERR_INVALIDARG_          = (HRESULT)0x800A0BB9;
static constexpr HRESULT AD_ERR_NOCURRENTREC_        = (HRESULT)0x800A0BCD;
static constexpr HRESULT AD_ERR_INVALIDCONN_         = (HRESULT)0x800A0E7D;
static constexpr HRESULT DISP_E_BADPARAMCOUNT_       = (HRESULT)0x8002000E;

static constexpr DWORD DXDIAG_DX9_SDK_VERSION_ = 111;

static constexpr WORD DISPATCH_METHOD_         = 0x1;
static constexpr WORD DISPATCH_PROPERTYGET_    = 0x2;
static constexpr WORD DISPATCH_PROPERTYPUT_    = 0x4;
static constexpr WORD DISPATCH_PROPERTYPUTREF_ = 0x8;

static constexpr size_t kMaxGuestStr   = 1u << 20;  /* 1M WCHARs */
static constexpr size_t kMaxStreamBytes = 64u << 20; /* 64 MiB cap */

/* ================================================================== Standard & Interface IIDs */

TT_GUID(IID_IDispatch_,                0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IErrorInfo_,               0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
TT_GUID(IID_IObjectSafety_,            0xCB5BDC81, 0x93C1, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
TT_GUID(IID_ISequentialStream_,        0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_,                  0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_,         0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);

/* dxdiagn */
TT_GUID(IID_IDxDiagProvider_,          0x9C6B4CB0, 0x23F8, 0x49CC, 0xA3, 0xED, 0x45, 0xA5, 0x50, 0x00, 0xA6, 0xD2);
TT_GUID(IID_IDxDiagContainer_,         0x7D0F462F, 0x4064, 0x4862, 0xBC, 0x7F, 0x93, 0x3E, 0x50, 0x58, 0xC1, 0x0F);

/* gameux */
TT_GUID(IID_IGameExplorer_,            0xE7B2FB72, 0xD728, 0x49B3, 0xA5, 0xF2, 0x18, 0xEB, 0xF5, 0xF1, 0x34, 0x9E);
TT_GUID(IID_IGameExplorer2_,           0x86874AA7, 0xA1ED, 0x450D, 0xA7, 0xEB, 0xB8, 0x9E, 0x20, 0xB2, 0xFF, 0xF3);
TT_GUID(IID_IGameStatistics_,          0x3887C9CA, 0x04A0, 0x42AE, 0xBC, 0x4C, 0x5F, 0xA6, 0xC7, 0x72, 0x11, 0x45);
TT_GUID(IID_IGameStatisticsMgr_,       0xAFF3EA11, 0xE70E, 0x407D, 0x95, 0xDD, 0x35, 0xE6, 0x12, 0xC4, 0x1C, 0xE2);

/* wuapi */
TT_GUID(IID_IAutomaticUpdatesSettings_,0x2EE48F22, 0xAF3C, 0x405F, 0x89, 0x70, 0xF7, 0x1B, 0xE1, 0x2E, 0xE9, 0xA2);
TT_GUID(IID_IAutomaticUpdates_,        0x673425BF, 0xC082, 0x4C7C, 0xBD, 0xFD, 0x56, 0x94, 0x64, 0xB8, 0xE0, 0xCE);
TT_GUID(IID_ISystemInformation_,       0xADE87BF7, 0x7B56, 0x4275, 0x8F, 0xAB, 0xB9, 0xB0, 0xE5, 0x91, 0x84, 0x4B);
TT_GUID(IID_IInstallationResult_,      0xA43C56D6, 0x7451, 0x48D4, 0xAF, 0x96, 0xB6, 0xCD, 0x2D, 0x0D, 0x9B, 0x7A);
TT_GUID(IID_IUpdateInstaller_,         0x7B929C68, 0xCCDC, 0x4226, 0x96, 0xB1, 0x87, 0x24, 0x60, 0x0B, 0x54, 0xC2);
TT_GUID(IID_ISearchResult_,            0xD40CFF62, 0xE08C, 0x4498, 0x94, 0x1A, 0x01, 0xE2, 0x5F, 0x0F, 0xD3, 0x3C);
TT_GUID(IID_IUpdateSearcher_,          0x8F45ABF1, 0xF9AE, 0x4B95, 0xA9, 0x33, 0xF0, 0xF6, 0x6E, 0x50, 0x56, 0xEA);
TT_GUID(IID_IDownloadResult_,          0xDAA4FDD0, 0x4727, 0x4DBE, 0xA1, 0xE7, 0x74, 0x5D, 0xCA, 0x31, 0x71, 0x44);
TT_GUID(IID_IUpdateDownloader_,        0x68F1C6F9, 0x7ECC, 0x4666, 0xA4, 0x64, 0x24, 0x7F, 0xE1, 0x24, 0x96, 0xC3);
TT_GUID(IID_IUpdateSession_,           0x816858A4, 0x260D, 0x4260, 0x93, 0x3A, 0x25, 0x85, 0xF1, 0xAB, 0xC7, 0x6B);
TT_GUID(IID_IWindowsUpdateAgentInfo_,  0x85713FA1, 0x7796, 0x4FA2, 0xBE, 0x3B, 0xE2, 0xD6, 0x12, 0x4D, 0xD3, 0x73);
TT_GUID(IID_IStringCollection_,        0xEFF90582, 0x2DDC, 0x480F, 0xA0, 0x6D, 0x60, 0xF3, 0xFB, 0xC3, 0x62, 0xC3);

/* msado15 */
TT_GUID(IID__ADO_,                     0x00000534, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Connection15_,             0x00000515, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Connection_,              0x00000550, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Command15_,                0x00000508, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Command25_,                0x0000054E, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Command_,                 0xB08400BD, 0xF9D1, 0x4D02, 0xB8, 0x56, 0x71, 0xD5, 0xDB, 0xA1, 0x23, 0xE9);
TT_GUID(IID_ADOCommandConstruction_,   0x00000517, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Parameter_,               0x0000050C, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Record_,                  0x00000562, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Recordset15_,              0x0000050E, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Recordset20_,              0x0000054F, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID_Recordset21_,              0x00000555, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Recordset_,               0x00000556, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(IID__Stream_,                  0x00000565, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);

/* oledb32 / msdasql */
TT_GUID(IID_IDataSourceLocator_,       0x2206CCB2, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
TT_GUID(IID_IDBPromptInitialize_,      0x2206CCB0, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
TT_GUID(IID_IDataInitialize_,          0x2206CCB1, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
TT_GUID(IID_IDataConvert_,             0x0C733A8D, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IDCInfo_,                  0x0C733A9C, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IErrorRecords_,            0x0C733A67, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IRowPosition_,             0x0C733A94, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IDBInitialize_,            0x0C733A8B, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IDBProperties_,            0x0C733A8A, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_ISourcesRowset_,           0x0C733A1E, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);

/* dhtmled.ocx */
TT_GUID(IID_IDHTMLSafe_,               0xCE04B590, 0x2B1F, 0x11D2, 0x8D, 0x1E, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
TT_GUID(IID_IDHTMLEdit_,               0xCE04B591, 0x2B1F, 0x11D2, 0x8D, 0x1E, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);

/* DMO / MFT (msvdsp, mfwmaaec) */
TT_GUID(IID_IMediaObject_,             0xD8AD0F58, 0x5494, 0x4102, 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4);
TT_GUID(IID_IMFTransform_,             0xBF94C121, 0x5B05, 0x4E6F, 0x80, 0x00, 0xBA, 0x59, 0x89, 0x61, 0x41, 0x4D);

/* msttsengine / sapi */
TT_GUID(IID_ISpTTSEngine_,             0xA74D7C8E, 0x4CC5, 0x4F2F, 0xA6, 0xEB, 0x80, 0x4D, 0xEE, 0x18, 0x50, 0x0E);
TT_GUID(IID_ISpDataKey_,               0x14056581, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
TT_GUID(IID_ISpRegDataKey_,            0x92A66E2B, 0xC830, 0x4149, 0x83, 0xDF, 0x6F, 0xC2, 0xBA, 0x1E, 0x7A, 0x5B);
TT_GUID(IID_ISpObjectTokenCategory_,   0x2D3D3845, 0x39AF, 0x4850, 0xBB, 0xF9, 0x40, 0xB4, 0x97, 0x80, 0x01, 0x1D);
TT_GUID(IID_ISpObjectToken_,           0x14056589, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
TT_GUID(IID_IEnumSpObjectTokens_,      0x06B64F9E, 0x7FDA, 0x11D2, 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(IID_ISpObjectTokenEnumBuilder_,0x06B64F9F, 0x7FDA, 0x11D2, 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(IID_ISpObjectWithToken_,       0x5B559F40, 0xE952, 0x11D2, 0xBB, 0x91, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
TT_GUID(IID_ISpResourceManager_,       0x93384E18, 0x5014, 0x43D5, 0xAD, 0xBB, 0xA7, 0x8E, 0x05, 0x59, 0x26, 0xBD);
TT_GUID(IID_ISpStreamFormat_,          0xBED530BE, 0x2606, 0x4F4D, 0xA1, 0xC0, 0x54, 0xC5, 0xCD, 0xA5, 0x56, 0x6F);
TT_GUID(IID_ISpStream_,                0x12E3CCA9, 0x7518, 0x44C5, 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E);
TT_GUID(IID_ISpAudio_,                 0xC05C768F, 0xFAE8, 0x4EC2, 0x8E, 0x07, 0x33, 0x83, 0x21, 0xC1, 0x24, 0x52);
TT_GUID(IID_ISpMMSysAudio_,            0x15806F6E, 0x1D70, 0x4B48, 0x98, 0xE6, 0x3B, 0x1A, 0x00, 0x75, 0x09, 0xAB);
TT_GUID(IID_ISpNotifySource_,          0x5EFF4AEF, 0x8487, 0x11D2, 0x96, 0x1C, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
TT_GUID(IID_ISpEventSource_,           0xBE7A9CCE, 0x5F9E, 0x11D2, 0x96, 0x0F, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
TT_GUID(IID_ISpEventSink_,             0xBE7A9CC9, 0x5F9E, 0x11D2, 0x96, 0x0F, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
TT_GUID(IID_ISpVoice_,                 0x6C44DF74, 0x72B9, 0x4992, 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4);
TT_GUID(IID_ISpProperties_,            0x5B4FB971, 0xB115, 0x4DE1, 0xAD, 0x97, 0xE4, 0x82, 0xE3, 0xBF, 0x6E, 0xE4);
TT_GUID(IID_ISpRecognizer_,            0xC2B5F241, 0xDAA0, 0x4507, 0x9E, 0x16, 0x5A, 0x1E, 0xAA, 0x2B, 0x7A, 0x5C);
TT_GUID(IID_ISpRecoContext_,           0xF740A62F, 0x7C15, 0x489E, 0x82, 0x34, 0x94, 0x0A, 0x33, 0xD9, 0x27, 0x2D);
TT_GUID(IID_ISpeechBaseStream_,        0x6450336F, 0x7D49, 0x4CED, 0x80, 0x97, 0x49, 0xD6, 0xDE, 0xE3, 0x72, 0x94);
TT_GUID(IID_ISpeechFileStream_,        0xAF67F125, 0xAB39, 0x4E93, 0xB4, 0xA2, 0xCC, 0x2E, 0x66, 0xE1, 0x82, 0xA7);
TT_GUID(IID_ISpeechVoice_,             0x269316D8, 0x57BD, 0x11D2, 0x9E, 0xEE, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(IID_ISpeechDataKey_,           0xCE17C09B, 0x4EFA, 0x44D5, 0xA4, 0xC9, 0x59, 0xD9, 0x58, 0x5A, 0xB0, 0xCD);
TT_GUID(IID_ISpeechObjectToken_,       0xC74A3ADC, 0xB727, 0x4500, 0xA8, 0x4A, 0xB5, 0x26, 0x72, 0x1C, 0x8B, 0x8C);
TT_GUID(IID_ISpeechObjectTokens_,      0x9285B776, 0x2E7B, 0x4BC0, 0xB5, 0x3E, 0x58, 0x0E, 0xB6, 0xFA, 0x96, 0x7F);
TT_GUID(IID_ISpeechObjectTokenCategory_,0xCA7EAC50, 0x2D01, 0x4145, 0x86, 0xD4, 0x5A, 0xE7, 0xD7, 0x0F, 0x44, 0x69);
TT_GUID(IID_IEnumVARIANT_,             0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_,                0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISpTTSEngineSite_,         0x9880499B, 0xCCE9, 0x11D2, 0xB5, 0x03, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(SPDFID_WaveFormatEx_,          0xC31ADBAE, 0x527F, 0x4FF5, 0xA2, 0x30, 0xF6, 0x2B, 0xB6, 0x1F, 0xF7, 0x0C);

/* objsel, rtscom, msident, dsuiext, mmcndmgr, dx8vb */
TT_GUID(IID_IDsObjectPicker_,          0x0C87E64E, 0x3B7A, 0x11D2, 0xB9, 0xE0, 0x00, 0xC0, 0x4F, 0xD8, 0xDB, 0xF7);
TT_GUID(IID_IRealTimeStylus_,          0xA8BB5D22, 0x3144, 0x4A7B, 0x93, 0xCD, 0xF3, 0x4A, 0x16, 0xBE, 0x51, 0x3A);
TT_GUID(IID_IInkCursors_,              0xA248C1AC, 0xC698, 0x4E06, 0x9E, 0x5C, 0xD5, 0x7F, 0x77, 0xC7, 0xE6, 0x47);
TT_GUID(IID_IUserIdentity_,            0xA9AE6C8E, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
TT_GUID(IID_IEnumUserIdentity_,        0xA9AE6C8F, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
TT_GUID(IID_IUserIdentityManager_,     0xA9AE6C90, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
TT_GUID(IID_IDsDisplaySpecifier_,      0x1AB4A8C0, 0x6A0B, 0x11D2, 0xAD, 0x49, 0x00, 0xC0, 0x4F, 0xA3, 0x1A, 0x86);
TT_GUID(IID_IMMCVersionInfo_,          0xA8D2C5FE, 0xCDCB, 0x4B9D, 0xBD, 0xE5, 0xA2, 0x73, 0x43, 0xFF, 0x54, 0xBC);
TT_GUID(IID_ID3DX8_,                   0x3AC50043, 0xCF82, 0x4C44, 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01);
TT_GUID(IID_IDirectX8_,                0xE7FF1301, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);

/* ================================================================== All 46 CLSIDs */

/* dxdiagn (1) */
TT_GUID(CLSID_DxDiagProvider_,         0xA65B8071, 0x3BFE, 0x4213, 0x9A, 0x5B, 0x49, 0x1D, 0xA4, 0x46, 0x1C, 0xA7);

/* gameux (2) */
TT_GUID(CLSID_GameExplorer_,           0x9A5EA990, 0x3034, 0x4D6F, 0x91, 0x28, 0x01, 0xF3, 0xC6, 0x10, 0x22, 0xBC);
TT_GUID(CLSID_GameStatistics_,         0xDBC85A2C, 0xC0DC, 0x4961, 0xB6, 0xE2, 0xD2, 0x8B, 0x62, 0xC1, 0x1A, 0xD4);

/* wuapi (5) */
TT_GUID(CLSID_AutomaticUpdates_,       0xBFE18E9C, 0x6D87, 0x4450, 0xB3, 0x7C, 0xE0, 0x2F, 0x0B, 0x37, 0x38, 0x03);
TT_GUID(CLSID_SystemInformation_,      0xC01B9BA0, 0xBEA7, 0x41BA, 0xB6, 0x04, 0xD0, 0xA3, 0x6F, 0x46, 0x91, 0x33);
TT_GUID(CLSID_UpdateInstaller_,        0xD2E0FE7F, 0xD23E, 0x48E1, 0x93, 0xC0, 0x6F, 0xA8, 0xCC, 0x34, 0x64, 0x74);
TT_GUID(CLSID_UpdateSession_,          0x4CB43D7F, 0x7EEE, 0x4906, 0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE);
TT_GUID(CLSID_WindowsUpdateAgentInfo_, 0xC2E88C2F, 0x6F5B, 0x4AAA, 0x89, 0x4B, 0x55, 0xC8, 0x47, 0xAD, 0x3A, 0x2D);
TT_GUID(CLSID_StringCollection_,       0x72C97D74, 0x7C3B, 0x40AE, 0xB7, 0x7D, 0xAB, 0xDB, 0x22, 0xEB, 0xA6, 0xFB);

/* msado15 (6) */
TT_GUID(CLSID_ADOCommand_,             0x00000507, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(CLSID_ADOConnection_,          0x00000514, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(CLSID_ADOParameter_,           0x0000050B, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(CLSID_ADORecord_,              0x00000560, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(CLSID_ADORecordset_,           0x00000535, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
TT_GUID(CLSID_ADOStream_,              0x00000566, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);

/* oledb32 (5) */
TT_GUID(CLSID_DataLinks_,              0x2206CDB2, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
TT_GUID(CLSID_MSDAINITIALIZE_,         0x2206CDB0, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
TT_GUID(CLSID_OLEDB_CONVERSIONLIB_,    0xC8B522D1, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(CLSID_OLEDB_EXTENDEDERRINFO_,  0xC8B522CF, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(CLSID_OLEDB_ROWPOSITIONLIB_,   0x2048EEE6, 0x7FA2, 0x11D0, 0x9E, 0x6A, 0x00, 0xA0, 0xC9, 0x13, 0x8C, 0x29);

/* msdasql (2) */
TT_GUID(CLSID_MSDASQL_,                0xC8B522CB, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(CLSID_MSDASQLEnumerator_,      0xC8B522CD, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);

/* dhtmled.ocx (2) */
TT_GUID(CLSID_DHTMLEdit_,              0x2D360200, 0xFFF5, 0x11D1, 0x8D, 0x03, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
TT_GUID(CLSID_DHTMLSafe_,              0x2D360201, 0xFFF5, 0x11D1, 0x8D, 0x03, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);

/* msvdsp (2) */
TT_GUID(CLSID_CColorControlDmo_,       0x798059F0, 0x89CA, 0x4160, 0xB3, 0x25, 0xAE, 0xB4, 0x8E, 0xFE, 0x4F, 0x9A);
TT_GUID(CLSID_CFrameRateConvertDmo_,   0x01F36CE2, 0x0907, 0x4D8B, 0x97, 0x9D, 0xF1, 0x51, 0xBE, 0x91, 0xC8, 0x83);

/* mfwmaaec (1) */
TT_GUID(CLSID_CWMAudioAEC_,            0x745057C7, 0xF353, 0x4F2D, 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E);

/* msttsengine (1) */
TT_GUID(CLSID_TTSEngineCom_,           0xC64501F6, 0xE6E6, 0x451F, 0xA1, 0x50, 0x25, 0xD0, 0x83, 0x9B, 0xC5, 0x10);

/* objsel (1) */
TT_GUID(CLSID_DsObjectPicker_,         0x17D6CCD8, 0x3B7B, 0x11D2, 0xB9, 0xE0, 0x00, 0xC0, 0x4F, 0xD8, 0xDB, 0xF7);

/* rtscom (1) */
TT_GUID(CLSID_RealTimeStylus_,         0xE26B366D, 0xF998, 0x43CE, 0x83, 0x6F, 0xCB, 0x6D, 0x90, 0x44, 0x32, 0xB0);

/* msident (1) */
TT_GUID(CLSID_UserIdentityManager_,    0xA9AE6C91, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);

/* dsuiext (1) */
TT_GUID(CLSID_DisplaySpecifier_,       0x1AB4A8C0, 0x6A0B, 0x11D2, 0xAD, 0x49, 0x00, 0xC0, 0x4F, 0xA3, 0x1A, 0x86);

/* mmcndmgr (1) */
TT_GUID(CLSID_MMCVersionInfo_,         0xD6FEDB1D, 0xCF21, 0x4BD9, 0xAF, 0x3B, 0xC5, 0x46, 0x8E, 0x9C, 0x66, 0x84);

/* sapi (12) */
TT_GUID(CLSID_SpDataKey_,              0xD9F6EE60, 0x58C9, 0x458B, 0x88, 0xE1, 0x2F, 0x90, 0x8F, 0xD7, 0xF8, 0x7C);
TT_GUID(CLSID_SpFileStream_,           0x947812B3, 0x2AE1, 0x4644, 0xBA, 0x86, 0x9E, 0x90, 0xDE, 0xD7, 0xEC, 0x91);
TT_GUID(CLSID_SpMMAudioEnum_,          0xAB1890A0, 0xE91F, 0x11D2, 0xBB, 0x91, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
TT_GUID(CLSID_SpMMAudioIn_,            0xCF3D2E50, 0x53F2, 0x11D2, 0x96, 0x0C, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
TT_GUID(CLSID_SpMMAudioOut_,           0xA8C680EB, 0x3D32, 0x11D2, 0x9E, 0xE7, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(CLSID_SpObjectToken_,          0xEF411752, 0x3736, 0x4CB4, 0x9C, 0x8C, 0x8E, 0xF4, 0xCC, 0xB5, 0x8E, 0xFE);
TT_GUID(CLSID_SpObjectTokenCategory_,  0xA910187F, 0x0C7A, 0x45AC, 0x92, 0xCC, 0x59, 0xED, 0xAF, 0xB7, 0x7B, 0x53);
TT_GUID(CLSID_SpObjectTokenEnum_,      0x3918D75F, 0x0ACB, 0x41F2, 0xB7, 0x33, 0x92, 0xAA, 0x15, 0xBC, 0xEC, 0xF6);
TT_GUID(CLSID_SpResourceManager_,      0x96749373, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
TT_GUID(CLSID_SpSharedRecognizer_,     0x3BEE4890, 0x4FE9, 0x4A37, 0x8C, 0x1E, 0x5E, 0x7E, 0x12, 0x79, 0x1C, 0x1F);
TT_GUID(CLSID_SpStream_,               0x715D9C59, 0x4442, 0x11D2, 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
TT_GUID(CLSID_SpVoice_,                0x96749377, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);

/* dx8vb (2) */
TT_GUID(CLSID_D3DX8_,                  0x58356C5D, 0x0BFD, 0x48ED, 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE);
TT_GUID(CLSID_DirectX8_,               0xE7FF1300, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);

/* ================================================================== Helpers */

template <typename Fn>
static inline Fn lookup_fn(const char *dll, const char *name)
{
    return reinterpret_cast<Fn>(tt_builtin_lookup(dll, name));
}

template <typename T>
class ComBox {
    tt::ComBoxNode<T> *h_ = nullptr;
public:
    ComBox() = default;
    ComBox(std::nullptr_t) noexcept {}
    explicit ComBox(tt::ComBoxNode<T> *h) noexcept : h_(h) {}
    ComBox(const ComBox &o) noexcept : h_(o.h_) { if (h_) h_->pin(); }
    ComBox(ComBox &&o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    ComBox &operator=(const ComBox &o)
    {
        if (h_ != o.h_) {
            tt::ComBoxNode<T> *old = h_;
            h_ = o.h_;
            if (h_) h_->pin();
            if (old) old->release();
        }
        return *this;
    }
    ComBox &operator=(ComBox &&o) noexcept
    {
        if (this != &o) {
            tt::ComBoxNode<T> *old = h_;
            h_ = o.h_;
            o.h_ = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~ComBox() { reset(); }
    void reset()
    {
        tt::ComBoxNode<T> *old = h_;
        h_ = nullptr;
        if (old) old->release();
    }
    explicit operator bool() const noexcept { return h_ != nullptr; }
    bool operator==(std::nullptr_t) const noexcept { return !h_; }
    bool operator!=(std::nullptr_t) const noexcept { return h_ != nullptr; }
    bool operator==(const ComBox &o) const noexcept { return h_ == o.h_; }
    bool operator!=(const ComBox &o) const noexcept { return h_ != o.h_; }
    tt::ComBoxNode<T> *operator->() const noexcept { return h_; }
    tt::ComBoxNode<T> *node() const noexcept { return h_; }
    tt::ComBoxNode<T> *detach() noexcept { auto *r = h_; h_ = nullptr; return r; }
};

template <typename T>
struct ComBoxPin {
    tt::ComBoxNode<T> *h_ = nullptr;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) explicit ComBoxPin(ComBox<T> &&box)
        : h_(box.detach()),
          undo_(static_cast<void *>(h_), [](void *p) { if (p) static_cast<tt::ComBoxNode<T> *>(p)->release(); }) {}
    __attribute__((always_inline)) explicit ComBoxPin(const ComBox<T> &box)
        : h_(box.node()),
          undo_(nullptr, [](void *p) { if (p) static_cast<tt::ComBoxNode<T> *>(p)->release(); })
    {
        if (h_) { h_->pin(); undo_.held(h_); }
    }
    __attribute__((always_inline)) ~ComBoxPin()
    {
        undo_.end();
        if (h_) h_->release();
    }
    explicit operator bool() const noexcept { return h_ != nullptr && h_->ptr != nullptr; }
    T *ptr() const noexcept { return h_ ? h_->ptr : nullptr; }
    ComBoxPin(const ComBoxPin &) = delete;
    ComBoxPin &operator=(const ComBoxPin &) = delete;
};

template <typename T>
static ComBox<T> adopt_com(T *p)
{
    return ComBox<T>(tt::ComBoxNode<T>::adopt(p));
}

template <typename T>
static T *qi_guest(IUnknown *u, const GUID &iid, std::initializer_list<size_t> slots = {})
{
    if (!tt_probe_com_slots(u, {})) return nullptr;
    T *out = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = u->QueryInterface(iid, reinterpret_cast<void **>(&out)); }
    if (hr < 0 || !out) return nullptr;
    if (!tt_probe_com_slots(out, slots)) { tt::com_release_safe(out); return nullptr; }
    return out;
}

template <typename T>
static void hold_com_safe(tt::CallRefs &refs, T *p)
{
    if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<T *>(q)); });
}

struct VarBoxNode {
    LONG refs = 1;
    VARIANT v;
    explicit VarBoxNode(VARIANT adopted) : v(adopted) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            VARIANT tmp = v;
            delete this;
            tt_VariantClear(&tmp);
        }
    }
    static VarBoxNode *adopt(VARIANT adopted)
    {
        auto *n = new (std::nothrow) VarBoxNode(adopted);
        if (!n) tt_VariantClear(&adopted);
        return n;
    }
};

class VarBox {
    VarBoxNode *h_ = nullptr;
public:
    VarBox() = default;
    VarBox(std::nullptr_t) noexcept {}
    explicit VarBox(VarBoxNode *h) noexcept : h_(h) {}
    VarBox(const VarBox &o) noexcept : h_(o.h_) { if (h_) h_->pin(); }
    VarBox(VarBox &&o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    VarBox &operator=(const VarBox &o)
    {
        if (h_ != o.h_) {
            VarBoxNode *old = h_;
            h_ = o.h_;
            if (h_) h_->pin();
            if (old) old->release();
        }
        return *this;
    }
    VarBox &operator=(VarBox &&o) noexcept
    {
        if (this != &o) {
            VarBoxNode *old = h_;
            h_ = o.h_;
            o.h_ = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~VarBox() { reset(); }
    void reset()
    {
        VarBoxNode *old = h_;
        h_ = nullptr;
        if (old) old->release();
    }
    explicit operator bool() const noexcept { return h_ != nullptr; }
    bool operator==(std::nullptr_t) const noexcept { return !h_; }
    bool operator!=(std::nullptr_t) const noexcept { return h_ != nullptr; }
    VarBoxNode *operator->() const noexcept { return h_; }
};

static VarBox adopt_var(VARIANT v)
{
    return VarBox(VarBoxNode::adopt(v));
}

static inline bool probe_qi_args(const GUID *p, void **out, HRESULT *fail_hr)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) {
        *fail_hr = E_POINTER;
        return false;
    }
    *out = nullptr;
    if (!p || !tt_mem_readable(p, sizeof(GUID))) {
        *fail_hr = E_INVALIDARG;
        return false;
    }
    return true;
}

static bool safe_read_wstr(const WCHAR *s, std::u16string *out, bool allow_null = true) { return out && tt_read_guest_wstr(s, *out, kMaxGuestStr, allow_null); }

static bool ascii_ieq(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }
static bool ascii_ieq_cstr(const std::u16string &a, const char *b) { return b && tt_u16_ascii_ieq(a, b); }

static BSTR alloc_bstr(const std::u16string &w)
{
    return tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(w.data()), (UINT)w.size());
}

static WCHAR *alloc_cotask_wstr(const std::u16string &w)
{
    size_t n = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &n)) return nullptr;
    size_t bytes = 0;
    if (!tt::checked_mul(n, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    p[w.size()] = 0;
    return p;
}

static HRESULT write_wstr_buf(const std::u16string &src, WCHAR *dst, DWORD cch, HRESULT overflow_hr)
{
    if (!dst || cch == 0) return overflow_hr;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
    if (!tt_mem_writable(dst, bytes)) return E_POINTER;
    if (src.size() + 1 > (size_t)cch) {
        if (cch > 1) memcpy(dst, src.data(), ((size_t)cch - 1) * sizeof(WCHAR));
        dst[cch - 1] = 0;
        return overflow_hr;
    }
    if (!src.empty()) memcpy(dst, src.data(), src.size() * sizeof(WCHAR));
    dst[src.size()] = 0;
    return S_OK;
}

static HRESULT copy_bstr_out(const std::u16string &s, BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
    BSTR b = alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    *out = b;
    return S_OK;
}

/* Deep-copies a guest VARIANT into an owned, non-VT_BYREF VARIANT after probing all pointers.
 * Rejects cyclic/nested VT_BYREF|VT_VARIANT chains, unwritable/unreadable pointees, and invalid
 * BSTR/COM/SAFEARRAY payloads so tt_VariantCopy/tt_VariantChangeType never dereference bad memory
 * and VarBox never stores dangling stack VT_BYREF pointers. */
static HRESULT safe_copy_variant_ind(const VARIANT *src, VARIANT *dst)
{
    if (!dst) return E_POINTER;
    tt_VariantInit(dst);
    if (!src || !tt_mem_readable(src, sizeof(VARIANT))) return E_INVALIDARG;

    VARIANT cur = *src;
    if (cur.vt == (VT_BYREF | VT_VARIANT)) {
        if (!cur.pvarVal || !tt_mem_readable(cur.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
        cur = *cur.pvarVal;
        if (cur.vt == (VT_BYREF | VT_VARIANT)) return E_INVALIDARG; /* reject cycles/nested chains */
    }

    if (cur.vt & VT_VECTOR) return DISP_E_BADVARTYPE;

    VARIANT val;
    tt_VariantInit(&val);
    if (cur.vt & VT_BYREF) {
        if (!cur.byref) return E_INVALIDARG;
        VARTYPE base = (VARTYPE)(cur.vt & ~VT_BYREF);
        if (base & VT_ARRAY) {
            if (!tt_mem_readable(cur.byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
            val.vt = base;
            memcpy(&val.parray, cur.byref, sizeof(SAFEARRAY *));
        } else {
            val.vt = base;
            switch (base) {
            case VT_I1: case VT_UI1:
                if (!tt_mem_readable(cur.byref, 1)) return E_INVALIDARG;
                memcpy(&val.bVal, cur.byref, 1);
                break;
            case VT_I2: case VT_UI2: case VT_BOOL:
                if (!tt_mem_readable(cur.byref, 2)) return E_INVALIDARG;
                memcpy(&val.iVal, cur.byref, 2);
                break;
            case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR:
                if (!tt_mem_readable(cur.byref, 4)) return E_INVALIDARG;
                memcpy(&val.lVal, cur.byref, 4);
                break;
            case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
                if (!tt_mem_readable(cur.byref, 8)) return E_INVALIDARG;
                memcpy(&val.llVal, cur.byref, 8);
                break;
            case VT_DECIMAL:
                if (!tt_mem_readable(cur.byref, sizeof(DECIMAL_))) return E_INVALIDARG;
                memcpy(&val.decVal, cur.byref, sizeof(DECIMAL_));
                val.vt = VT_DECIMAL;
                break;
            case VT_BSTR:
                if (!tt_mem_readable(cur.byref, sizeof(BSTR))) return E_INVALIDARG;
                memcpy(&val.bstrVal, cur.byref, sizeof(BSTR));
                break;
            case VT_UNKNOWN:
                if (!tt_mem_readable(cur.byref, sizeof(IUnknown *))) return E_INVALIDARG;
                memcpy(&val.punkVal, cur.byref, sizeof(IUnknown *));
                break;
            case VT_DISPATCH:
                if (!tt_mem_readable(cur.byref, sizeof(IDispatch *))) return E_INVALIDARG;
                memcpy(&val.pdispVal, cur.byref, sizeof(IDispatch *));
                break;
            default:
                return DISP_E_BADVARTYPE;
            }
        }
    } else {
        val = cur;
    }

    if (val.vt & VT_ARRAY) {
        VARTYPE elem = (VARTYPE)(val.vt & VT_TYPEMASK);
        bool scalar_elem = (elem == VT_I1 || elem == VT_UI1 || elem == VT_I2 || elem == VT_UI2 ||
                            elem == VT_I4 || elem == VT_UI4 || elem == VT_I8 || elem == VT_UI8 ||
                            elem == VT_R4 || elem == VT_R8 || elem == VT_BOOL || elem == VT_CY ||
                            elem == VT_DATE || elem == VT_ERROR || elem == VT_INT || elem == VT_UINT);
        if (!scalar_elem) return DISP_E_BADVARTYPE;
        if (!val.parray) { dst->vt = val.vt; dst->parray = nullptr; return S_OK; }
        if (!tt_mem_readable(val.parray, sizeof(SAFEARRAY))) return E_INVALIDARG;
        SAFEARRAY sa{};
        memcpy(&sa, val.parray, sizeof(sa));
        if (sa.cDims != 1 || sa.cbElements == 0) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)sa.rgsabound[0].cElements, (size_t)sa.cbElements, &bytes) ||
            bytes > kMaxStreamBytes) return E_INVALIDARG;
        if (bytes > 0 && (!sa.pvData || !tt_mem_readable(sa.pvData, bytes))) return E_INVALIDARG;
        using fn_create_vec = SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG);
        using fn_destroy = HRESULT (WINAPI *)(SAFEARRAY *);
        auto sa_create_vec = lookup_fn<fn_create_vec>("oleaut32", "SafeArrayCreateVector");
        auto sa_destroy = lookup_fn<fn_destroy>("oleaut32", "SafeArrayDestroy");
        if (!sa_create_vec || !sa_destroy) return E_FAIL;
        SAFEARRAY *copy = sa_create_vec(elem, sa.rgsabound[0].lLbound, sa.rgsabound[0].cElements);
        if (!copy) return E_OUTOFMEMORY;
        if (copy->cbElements != sa.cbElements) { sa_destroy(copy); return E_INVALIDARG; }
        if (bytes > 0 && !tt_peek_copy(copy->pvData, sa.pvData, bytes)) { sa_destroy(copy); return E_INVALIDARG; }
        dst->vt = val.vt;
        dst->parray = copy;
        return S_OK;
    }

    switch (val.vt) {
    case VT_EMPTY: case VT_NULL:
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL:
    case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR:
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
    case VT_DECIMAL:
        *dst = val;
        return S_OK;
    case VT_BSTR: {
        std::u16string s;
        if (!safe_read_wstr(val.bstrVal, &s, true)) return E_INVALIDARG;
        if (val.bstrVal == nullptr) { dst->vt = VT_BSTR; dst->bstrVal = nullptr; return S_OK; }
        BSTR b = alloc_bstr(s);
        if (!b) return E_OUTOFMEMORY;
        dst->vt = VT_BSTR;
        dst->bstrVal = b;
        return S_OK;
    }
    case VT_UNKNOWN:
        if (val.punkVal) {
            if (!tt_probe_com_slots(val.punkVal, {})) return E_INVALIDARG;
            { tt::AppCall app; val.punkVal->AddRef(); }
        }
        dst->vt = VT_UNKNOWN;
        dst->punkVal = val.punkVal;
        return S_OK;
    case VT_DISPATCH:
        if (val.pdispVal) {
            if (!tt_probe_com_slots(val.pdispVal, {})) return E_INVALIDARG;
            { tt::AppCall app; val.pdispVal->AddRef(); }
        }
        dst->vt = VT_DISPATCH;
        dst->pdispVal = val.pdispVal;
        return S_OK;
    default:
        return DISP_E_BADVARTYPE;
    }
}

static HRESULT variant_to_u16(const VARIANT *v, std::u16string *out)
{
    out->clear();
    VARIANT owned;
    HRESULT hr = safe_copy_variant_ind(v, &owned);
    if (hr < 0) return hr;
    if (owned.vt == VT_EMPTY || owned.vt == VT_NULL) return S_OK;
    if (owned.vt == VT_BSTR) {
        bool ok = safe_read_wstr(owned.bstrVal, out, true);
        tt_VariantClear(&owned);
        return ok ? S_OK : E_INVALIDARG;
    }
    if ((owned.vt & VT_ARRAY) || owned.vt == VT_UNKNOWN || owned.vt == VT_DISPATCH) {
        tt_VariantClear(&owned);
        return DISP_E_TYPEMISMATCH;
    }
    VARIANT tmp;
    tt_VariantInit(&tmp);
    hr = tt_VariantChangeType(&tmp, &owned, 0, VT_BSTR);
    tt_VariantClear(&owned);
    if (hr < 0) return hr;
    bool ok = safe_read_wstr(tmp.bstrVal, out, true);
    tt_VariantClear(&tmp);
    return ok ? S_OK : E_INVALIDARG;
}

static HRESULT default_get_type_info_count(UINT *n)
{
    if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
    *n = 0;
    return S_OK;
}

static HRESULT default_get_type_info(UINT, LCID, ITypeInfo **ti)
{
    if (ti) {
        if (!tt_mem_writable(ti, sizeof(ITypeInfo *))) return E_POINTER;
        *ti = nullptr;
    }
    return E_NOTIMPL;
}

struct DispEntry { const char *name; DISPID id; };

static HRESULT dispatch_get_ids(const DispEntry *tbl, size_t count, const GUID &iid,
                                WCHAR **names, UINT n, DISPID *ids)
{
    if (!tt_mem_readable(tt_refiid_ptr(iid), sizeof(GUID))) return E_INVALIDARG;
    if (n == 0) return S_OK;
    size_t name_bytes = 0, id_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &name_bytes) ||
        !tt::checked_mul((size_t)n, sizeof(DISPID), &id_bytes)) return E_INVALIDARG;
    if (!names || !tt_mem_readable(names, name_bytes)) return E_POINTER;
    if (!ids || !tt_mem_writable(ids, id_bytes)) return E_POINTER;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < n; i++) {
        ids[i] = -1;
        std::u16string nm;
        if (!safe_read_wstr(names[i], &nm, false)) { hr = E_INVALIDARG; continue; }
        bool found = false;
        for (size_t k = 0; k < count; k++) {
            if (ascii_ieq_cstr(nm, tbl[k].name)) { ids[i] = tbl[k].id; found = true; break; }
        }
        if (!found && hr == S_OK) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

static HRESULT default_get_ids_of_names(const GUID &iid, WCHAR **names, UINT n, DISPID *ids)
{
    return dispatch_get_ids(nullptr, 0, iid, names, n, ids);
}

struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};

class SimpleEnumVariantObj final : public tt::Com<SimpleEnumVariantObj, IEnumVARIANT_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<VarBox> items_;
    size_t idx_ = 0;
public:
    explicit SimpleEnumVariantObj(std::vector<VarBox> items = {}, size_t idx = 0)
        : items_(std::move(items)), idx_(idx) {}
    ~SimpleEnumVariantObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumVARIANT_) {
            AddRef(); *out = static_cast<IEnumVARIANT_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        size_t bytes = 0;
        if (celt > 0 && (!rgVar || !tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes)))
            return E_POINTER;
        if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt > 1 && !pCeltFetched) return E_INVALIDARG;
        std::vector<VarBox> batch;
        pthread_mutex_lock(&mu_);
        while (batch.size() < celt && idx_ < items_.size()) batch.push_back(items_[idx_++]);
        pthread_mutex_unlock(&mu_);
        ULONG done = 0;
        for (size_t i = 0; i < batch.size(); i++) {
            tt_VariantInit(&rgVar[i]);
            if (batch[i]) {
                HRESULT hr = tt_VariantCopy(&rgVar[i], &batch[i]->v);
                if (hr < 0) {
                    for (ULONG j = 0; j < done; j++) tt_VariantClear(&rgVar[j]);
                    if (pCeltFetched) *pCeltFetched = 0;
                    return hr;
                }
            }
            done++;
        }
        if (pCeltFetched) *pCeltFetched = done;
        return done == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t rem = idx_ < items_.size() ? items_.size() - idx_ : 0;
        HRESULT hr = celt <= rem ? S_OK : S_FALSE;
        idx_ += std::min<size_t>(celt, rem);
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI Reset() override { pthread_mutex_lock(&mu_); idx_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumVARIANT_ *))) return E_POINTER;
        *pp = nullptr;
        pthread_mutex_lock(&mu_);
        auto copy = items_;
        size_t cur = idx_;
        pthread_mutex_unlock(&mu_);
        auto *o = new (std::nothrow) SimpleEnumVariantObj(std::move(copy), cur);
        if (!o) return E_OUTOFMEMORY;
        *pp = o;
        return S_OK;
    }
};

static GUID make_unique_guid()
{
    static uint64_t seq = 1;
    uint64_t s = __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
    uint64_t z1 = s * 0x9E3779B97F4A7C15ULL ^ (uint64_t)(uintptr_t)&seq;
    z1 = (z1 ^ (z1 >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z1 = (z1 ^ (z1 >> 27)) * 0x94D049BB133111EBULL;
    z1 ^= (z1 >> 31);
    uint64_t z2 = (s + 0xA5A5A5A5A5A5A5A5ULL) * 0x9E3779B97F4A7C15ULL;
    z2 = (z2 ^ (z2 >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z2 = (z2 ^ (z2 >> 27)) * 0x94D049BB133111EBULL;
    z2 ^= (z2 >> 31);
    GUID g;
    g.d1 = (DWORD)(z1 & 0xFFFFFFFFu);
    g.d2 = (WORD)((z1 >> 32) & 0xFFFFu);
    g.d3 = (WORD)(0x4000u | ((z1 >> 48) & 0x0FFFu));
    g.d4[0] = (BYTE)(0x80u | ((z2) & 0x3Fu));
    for (int i = 1; i < 8; i++) g.d4[i] = (BYTE)((z2 >> (i * 8)) & 0xFFu);
    return g;
}

/* ================================================================== Common Base COM Interfaces */

struct IObjectSafety_ : IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupportedOptions,
                                                     DWORD *pdwEnabledOptions) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwOptionSetMask,
                                                     DWORD dwEnabledOptions) = 0;
};

struct IServiceProvider_ : IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IErrorInfo_ : IUnknown {
    virtual HRESULT WINAPI GetGUID(GUID *pGUID) = 0;
    virtual HRESULT WINAPI GetSource(BSTR *pBstrSource) = 0;
    virtual HRESULT WINAPI GetDescription(BSTR *pBstrDescription) = 0;
    virtual HRESULT WINAPI GetHelpFile(BSTR *pBstrHelpFile) = 0;
    virtual HRESULT WINAPI GetHelpContext(DWORD *pdwHelpContext) = 0;
};

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct RECT_ {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
};

struct STATSTG_ {
    WCHAR *pwcsName;
    DWORD type;
    alignas(8) ULONGLONG cbSize;
    FILETIME_ mtime;
    FILETIME_ ctime;
    FILETIME_ atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits;
    DWORD reserved;
};
static_assert(sizeof(STATSTG_) == (TT_64 ? 80 : 72), "STATSTG ABI size");

struct ISequentialStream_ : IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IStream_ : ISequentialStream_ {
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_ *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_ **ppstm) = 0;
};

#pragma pack(push, 1)
struct WAVEFORMATEX_ {
    WORD wFormatTag;
    WORD nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD nBlockAlign;
    WORD wBitsPerSample;
    WORD cbSize;
};
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_) == 18);

template <typename Owner>
class ObjectSafetyTearOff final : public IObjectSafety_ {
    Owner *owner_;
    DWORD enabled_ = 0;
public:
    explicit ObjectSafetyTearOff(Owner *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *sup, DWORD *en) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        if (!sup || !tt_mem_writable(sup, sizeof(DWORD)) || !en || !tt_mem_writable(en, sizeof(DWORD)))
            return E_POINTER;
        *sup = 0x3; /* INTERFACESAFE_FOR_UNTRUSTED_CALLER | INTERFACESAFE_FOR_UNTRUSTED_DATA */
        *en = __atomic_load_n(&enabled_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD en) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        if (mask & ~0x3u) return E_FAIL;
        DWORD cur = __atomic_load_n(&enabled_, __ATOMIC_ACQUIRE);
        while (!__atomic_compare_exchange_n(&enabled_, &cur, (cur & ~mask) | (en & mask),
                                            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return S_OK;
    }
};

/* ================================================================== 1. dxdiagn (DxDiagProvider) */

struct DXDIAG_INIT_PARAMS_ {
    DWORD dwSize;
    DWORD dwDxDiagHeaderVersion;
    BOOL  bAllowWHQLChecks;
    void *pReserved;
};

struct IDxDiagContainer_ : IUnknown {
    virtual HRESULT WINAPI GetNumberOfChildContainers(DWORD *pdwCount) = 0;
    virtual HRESULT WINAPI EnumChildContainerNames(DWORD dwIndex, WCHAR *pwszContainer, DWORD cchContainer) = 0;
    virtual HRESULT WINAPI GetChildContainer(const WCHAR *pwszContainer, IDxDiagContainer_ **ppInstance) = 0;
    virtual HRESULT WINAPI GetNumberOfProps(DWORD *pdwCount) = 0;
    virtual HRESULT WINAPI EnumPropNames(DWORD dwIndex, WCHAR *pwszPropName, DWORD cchPropName) = 0;
    virtual HRESULT WINAPI GetProp(const WCHAR *pwszPropName, VARIANT *pvarProp) = 0;
};

struct IDxDiagProvider_ : IUnknown {
    virtual HRESULT WINAPI Initialize(DXDIAG_INIT_PARAMS_ *pParams) = 0;
    virtual HRESULT WINAPI GetRootContainer(IDxDiagContainer_ **ppInstance) = 0;
};

struct DxDiagProp {
    std::u16string name;
    VARTYPE vt = VT_EMPTY;
    std::u16string str_val;
    DWORD ui4_val = 0;
    LONG i4_val = 0;
    bool bool_val = false;
};

struct DxDiagNode {
    std::u16string name;
    std::vector<DxDiagProp> props;
    std::vector<std::shared_ptr<DxDiagNode>> children;

    void add_str(const char *k, const std::string &v)
    {
        DxDiagProp p; p.name = tt_ascii_to_u16(k); p.vt = VT_BSTR; p.str_val = tt_utf8_to_u16(v);
        props.push_back(std::move(p));
    }
    void add_ui4(const char *k, DWORD v)
    {
        DxDiagProp p; p.name = tt_ascii_to_u16(k); p.vt = VT_UI4; p.ui4_val = v;
        props.push_back(std::move(p));
    }
    void add_i4(const char *k, LONG v)
    {
        DxDiagProp p; p.name = tt_ascii_to_u16(k); p.vt = VT_I4; p.i4_val = v;
        props.push_back(std::move(p));
    }
    void add_bool(const char *k, bool v)
    {
        DxDiagProp p; p.name = tt_ascii_to_u16(k); p.vt = VT_BOOL; p.bool_val = v;
        props.push_back(std::move(p));
    }
    std::shared_ptr<DxDiagNode> add_child(const char *nm)
    {
        auto c = std::make_shared<DxDiagNode>();
        c->name = tt_ascii_to_u16(nm);
        children.push_back(c);
        return c;
    }
};

static std::string detect_cpu_brand()
{
    std::string b = tt_fp::cpu_brand();
    return b.empty() ? "x86_64 Processor" : b;
}

static std::shared_ptr<DxDiagNode> build_dxdiag_tree()
{
    auto root = std::make_shared<DxDiagNode>();

    /* DxDiag_SystemInfo */
    auto sys = root->add_child("DxDiag_SystemInfo");
    std::string host = "DESKTOP-PC";
    {
        typedef BOOL (WINAPI *fn_get_comp_name)(WCHAR *, DWORD *);
        auto fn = lookup_fn<fn_get_comp_name>("kernel32", "GetComputerNameW");
        if (fn) {
            WCHAR wbuf[256];
            DWORD sz = 256;
            if (fn(wbuf, &sz) && sz > 0 && sz < 256) {
                std::u16string u(reinterpret_cast<const char16_t *>(wbuf), sz);
                std::string s = tt_u16_to_utf8(u);
                if (!s.empty()) host = std::move(s);
            }
        }
    }
    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    uint64_t total_ram = 8ULL * 1024 * 1024 * 1024;
    uint64_t avail_ram = 4ULL * 1024 * 1024 * 1024;
    if (sysinfo(&si) == 0 && si.mem_unit > 0) {
        total_ram = (uint64_t)si.totalram * (uint64_t)si.mem_unit;
        avail_ram = (uint64_t)si.freeram * (uint64_t)si.mem_unit;
    }
    char buf[128];
    uint64_t ram_mb = total_ram / (1024ULL * 1024ULL);
    snprintf(buf, sizeof(buf), "%lluMB RAM", (unsigned long long)ram_mb);
    std::string ram_str = buf;
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)total_ram);
    std::string ull_ram_str = buf;
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)avail_ram);
    std::string ull_avail_str = buf;
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)(total_ram > avail_ram ? total_ram - avail_ram : 0));
    std::string ull_used_str = buf;

    sys->add_ui4("dwDirectXVersionMajor", 12);
    sys->add_ui4("dwDirectXVersionMinor", 0);
    sys->add_str("szDirectXVersionLetter", "");
    sys->add_str("szDirectXVersionEnglish", "DirectX 12");
    sys->add_str("szDirectXVersionLongEnglish", "DirectX 12");
    sys->add_ui4("dwOSMajorVersion", TT_WIN_MAJOR);
    sys->add_ui4("dwOSMinorVersion", TT_WIN_MINOR);
    sys->add_ui4("dwOSBuildNumber", TT_WIN_BUILD);
    sys->add_ui4("dwOSPlatformID", 2);
    sys->add_str("szOSEnglish", "Windows 11 Pro 64-bit (10.0, Build " TT_WIN_BUILD_STR ")");
    sys->add_str("szOSLocalized", "Windows 11 Pro 64-bit (10.0, Build " TT_WIN_BUILD_STR ")");
    sys->add_str("szOSExEnglish", "Windows 11 Pro 64-bit");
    sys->add_str("szOSExLocalized", "Windows 11 Pro 64-bit");
    sys->add_str("szOSExLongEnglish", "Windows 11 Pro 64-bit (10.0, Build " TT_WIN_BUILD_STR ")");
    sys->add_str("szOSExLongLocalized", "Windows 11 Pro 64-bit (10.0, Build " TT_WIN_BUILD_STR ")");
    sys->add_str("szMachineNameEnglish", host);
    sys->add_str("szMachineNameLocalized", host);
    sys->add_str("szProcessorEnglish", detect_cpu_brand());
    sys->add_str("szPhysicalMemoryEnglish", ram_str);
    sys->add_str("ullPhysicalMemory", ull_ram_str);
    sys->add_str("ullAvailPageFile", ull_avail_str);
    sys->add_str("ullUsedPageFile", ull_used_str);
    sys->add_str("szPageFileEnglish", "2048MB used, 4096MB available");
    sys->add_str("szPageFileLocalized", "2048MB used, 4096MB available");
    sys->add_str("szWindowsDir", "C:\\Windows");
    sys->add_str("szDxDiagVersion", "10.00." TT_WIN_BUILD_STR ".0001");
    std::string dmi_mfg = tt_fp::dmi("sys_vendor");
    std::string dmi_mod = tt_fp::dmi("product_name");
    std::string dmi_bios = tt_fp::dmi("bios_version");
    sys->add_str("szSystemManufacturerEnglish", dmi_mfg.empty() ? "System manufacturer" : dmi_mfg);
    sys->add_str("szSystemModelEnglish", dmi_mod.empty() ? "System Product Name" : dmi_mod);
    sys->add_str("szBIOSEnglish", dmi_bios.empty() ? "Default System BIOS" : dmi_bios);
    sys->add_str("szLanguageEnglish", "English");
    sys->add_str("szLanguagesEnglish", "English (Regional Setting: English)");
    sys->add_str("szLanguagesLocalized", "English (Regional Setting: English)");
    sys->add_str("szCSDVersion", "");
    sys->add_str("szTimeLocalized", "1/1/2026, 00:00:00");
    sys->add_str("szTimeEnglish", "1/1/2026, 00:00:00");
    sys->add_bool("bDebug", false);
    sys->add_bool("bBeta", false);
    sys->add_bool("bIsD3DDebugRuntime", false);
    sys->add_bool("bNECPC98", false);
    sys->add_bool("bNetMeetingRunning", false);

    /* DxDiag_DisplayDevices */
    auto disp = root->add_child("DxDiag_DisplayDevices");
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    if (adapters.empty()) {
        tt_display_adapter fb = {};
        tt_display_adapter_info(&fb);
        adapters.push_back(fb);
    }
    int mon_w = 1920, mon_h = 1080, mon_hz = 60, mon_bpp = 32;
    if (tt_wl_monitor_count() > 0) {
        tt_monitor *m0 = tt_wl_monitor(0);
        if (m0) {
            int w = m0->emu_w ? m0->emu_w : (m0->native_w ? m0->native_w : m0->logical_w);
            int h = m0->emu_h ? m0->emu_h : (m0->native_h ? m0->native_h : m0->logical_h);
            if (w > 0 && h > 0) { mon_w = w; mon_h = h; }
            if (m0->refresh_mhz > 0) mon_hz = (m0->refresh_mhz + 500) / 1000;
            if (m0->emu_bpp > 0) mon_bpp = m0->emu_bpp;
        }
    }
    tt_display_mon dmon = {};
    tt_display_monitor(0, &dmon);
    std::string mon_name = dmon.name[0] ? dmon.name : "Generic PnP Monitor";

    for (size_t i = 0; i < adapters.size(); i++) {
        const tt_display_adapter &ad = adapters[i];
        tt_display_driver drv = tt_display_driver_of(ad);
        char idx_s[16];
        snprintf(idx_s, sizeof idx_s, "%zu", i);
        auto gpu = disp->add_child(idx_s);
        const char *desc = ad.name[0] ? ad.name : "Microsoft Basic Display Adapter";
        gpu->add_str("szDescription", desc);
        gpu->add_str("szManufacturer", !drv.mfg.empty() ? drv.mfg : (ad.vendor[0] ? ad.vendor : "(Standard display types)"));
        gpu->add_str("szChipType", desc);
        gpu->add_str("szDACType", "Integrated RAMDAC");
        char dev_name[32];
        snprintf(dev_name, sizeof dev_name, "\\\\.\\DISPLAY%zu", i + 1);
        gpu->add_str("szDeviceName", dev_name);
        uint64_t vram_mb = ad.vram_total / (1024ULL * 1024ULL);
        snprintf(buf, sizeof buf, "%llu MB", (unsigned long long)(vram_mb ? vram_mb : 4096ULL));
        gpu->add_str("szDisplayMemoryEnglish", buf);
        gpu->add_str("szDisplayMemoryLocalized", buf);
        gpu->add_ui4("dwWidth", (uint32_t)mon_w);
        gpu->add_ui4("dwHeight", (uint32_t)mon_h);
        gpu->add_ui4("dwBpp", (uint32_t)mon_bpp);
        gpu->add_ui4("dwRefreshRate", (uint32_t)mon_hz);
        snprintf(buf, sizeof buf, "%d x %d (%d bit) (%dHz)", mon_w, mon_h, mon_bpp, mon_hz);
        gpu->add_str("szDisplayModeEnglish", buf);
        gpu->add_str("szDisplayModeLocalized", buf);
        gpu->add_ui4("dwDDIVersion", 12);
        gpu->add_str("szDDIVersionEnglish", "12");
        gpu->add_str("szDDIVersionLocalized", "12");
        snprintf(buf, sizeof buf, "0x%04X", (unsigned)ad.ven);
        gpu->add_str("szVendorId", buf);
        snprintf(buf, sizeof buf, "0x%04X", (unsigned)ad.dev);
        gpu->add_str("szDeviceId", buf);
        DWORD subsys = ((DWORD)ad.sdev << 16) | ad.sven;
        snprintf(buf, sizeof buf, "0x%08X", (unsigned)subsys);
        gpu->add_str("szSubSysId", buf);
        snprintf(buf, sizeof buf, "0x%04X", (unsigned)ad.rev);
        gpu->add_str("szRevisionId", buf);
        gpu->add_str("szKeyDeviceID", std::string("Enum\\") + tt_display_adapter_hwid(ad));
        std::string vid_key = "System\\CurrentControlSet\\Control\\Video\\"
            + tt_display_video_guid_str(ad.hash, ad.ven, ad.dev, ad.sven, ad.sdev, ad.rev) + "\\0000";
        gpu->add_str("szKeyDeviceKey", vid_key);
        snprintf(buf, sizeof buf, "{D7B71E3E-4340-11CF-A05B-5E84%04X%04X}", (unsigned)ad.ven, (unsigned)ad.dev);
        gpu->add_str("szDeviceIdentifier", buf);
        const char *drv_sys = ad.ven == 0x10DE ? "nvlddmkm.sys" : ad.ven == 0x1002 ? "amdkmdag.sys" :
                              ad.ven == 0x8086 ? "igdkmd64.sys" : "BasicDisplay.sys";
        gpu->add_str("szDriverName", drv_sys);
        if (!drv.version.empty()) gpu->add_str("szDriverVersion", drv.version);
        else {
            snprintf(buf, sizeof buf, "%u.%u.%u.%u", (unsigned)(TT_DISPLAY_DRIVER_VERSION >> 48),
                     (unsigned)(TT_DISPLAY_DRIVER_VERSION >> 32) & 0xFFFFu,
                     (unsigned)(TT_DISPLAY_DRIVER_VERSION >> 16) & 0xFFFFu,
                     (unsigned)TT_DISPLAY_DRIVER_VERSION & 0xFFFFu);
            gpu->add_str("szDriverVersion", buf);
        }
        gpu->add_str("szDriverAttributes", "Final Retail");
        gpu->add_str("szDriverLanguageEnglish", "English");
        gpu->add_str("szDriverLanguageLocalized", "English");
        gpu->add_str("szDriverDateEnglish", !drv.date.empty() ? drv.date : "1/1/2026 00:00:00");
        gpu->add_str("szDriverDateLocalized", !drv.date.empty() ? drv.date : "1/1/2026 00:00:00");
        gpu->add_str("szMonitorName", mon_name);
        snprintf(buf, sizeof buf, "%d,%d", mon_w, mon_h);
        gpu->add_str("szMonitorMaxRes", buf);
        gpu->add_ui4("iAdapter", (uint32_t)i);
        gpu->add_bool("b3DAccelerationExists", true);
        gpu->add_bool("b3DAccelerationEnabled", true);
        gpu->add_bool("bDDAccelerationEnabled", true);
        gpu->add_bool("bNoHardware", false);
        gpu->add_bool("bCanRenderWindow", true);
        gpu->add_bool("bDriverSigned", true);
        gpu->add_bool("bDriverSignedValid", true);
        gpu->add_bool("bDriverDebug", false);
        gpu->add_bool("bDriverBeta", false);
        gpu->add_bool("bAGPEnabled", true);
        gpu->add_bool("bAGPExists", true);
        gpu->add_bool("bAGPExistenceValid", true);
    }

    /* DxDiag_DirectSound */
    auto dsound = root->add_child("DxDiag_DirectSound");
    auto snd_devs = dsound->add_child("DxDiag_SoundDevices");
    auto snd0 = snd_devs->add_child("0");
    snd0->add_str("szDescription", "Primary Sound Driver");
    snd0->add_str("szDriverName", "hdaudio.sys");
    snd0->add_str("szDriverPath", "C:\\Windows\\system32\\drivers\\hdaudio.sys");
    snd0->add_str("szDriverVersion", "10.00." TT_WIN_BUILD_STR ".0001");
    snd0->add_str("szGuidDeviceID", "{00000000-0000-0000-0000-000000000000}");
    snd0->add_str("szHardwareID", "HDAUDIO\\FUNC_01");
    auto cap_devs = dsound->add_child("DxDiag_SoundCaptureDevices");
    auto cap0 = cap_devs->add_child("0");
    cap0->add_str("szDescription", "Primary Sound Capture Driver");
    cap0->add_str("szDriverName", "hdaudio.sys");
    cap0->add_str("szDriverPath", "C:\\Windows\\system32\\drivers\\hdaudio.sys");
    cap0->add_str("szGuidDeviceID", "{00000000-0000-0000-0000-000000000000}");
    cap0->add_str("szHardwareID", "HDAUDIO\\FUNC_01");

    /* DxDiag_DirectMusic (must precede DxDiag_DirectInput) */
    root->add_child("DxDiag_DirectMusic");

    /* DxDiag_DirectInput */
    auto dinput = root->add_child("DxDiag_DirectInput");
    auto di_devs = dinput->add_child("DxDiag_DirectInputDevices");
    auto di0 = di_devs->add_child("0");
    di0->add_str("szInstanceName", "Mouse");
    auto di1 = di_devs->add_child("1");
    di1->add_str("szInstanceName", "Keyboard");

    /* Standard auxiliary containers (exact Windows root child order) */
    root->add_child("DxDiag_DirectPlay");
    root->add_child("DxDiag_SystemDevices");
    root->add_child("DxDiag_DirectXFiles");
    root->add_child("DxDiag_DirectShowFilters");
    auto disks = root->add_child("DxDiag_LogicalDisks");
    auto disk0 = disks->add_child("0");
    disk0->add_str("szDriveLetter", "C:");
    disk0->add_str("szFileSystem", "NTFS");

    return root;
}

class DxDiagContainerObj final : public tt::Com<DxDiagContainerObj, IDxDiagContainer_> {
    std::shared_ptr<DxDiagNode> node_;
public:
    explicit DxDiagContainerObj(std::shared_ptr<DxDiagNode> n) : node_(std::move(n)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDxDiagContainer_) {
            AddRef();
            *out = static_cast<IDxDiagContainer_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetNumberOfChildContainers(DWORD *pdwCount) override
    {
        if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(DWORD))) return E_INVALIDARG;
        *pdwCount = (DWORD)node_->children.size();
        return S_OK;
    }

    HRESULT WINAPI EnumChildContainerNames(DWORD dwIndex, WCHAR *pwszContainer, DWORD cchContainer) override
    {
        if (!pwszContainer || cchContainer == 0) return E_INVALIDARG;
        if (dwIndex >= node_->children.size()) {
            if (tt_mem_writable(pwszContainer, sizeof(WCHAR))) pwszContainer[0] = 0;
            return E_INVALIDARG;
        }
        return write_wstr_buf(node_->children[dwIndex]->name, pwszContainer, cchContainer, DXDIAG_E_INSUFFICIENT_BUF_);
    }

    HRESULT WINAPI GetChildContainer(const WCHAR *pwszContainer, IDxDiagContainer_ **ppInstance) override
    {
        if (!ppInstance || !tt_mem_writable(ppInstance, sizeof(IDxDiagContainer_ *))) return E_INVALIDARG;
        if (!pwszContainer) return E_INVALIDARG;
        *ppInstance = nullptr;
        std::u16string path;
        if (!safe_read_wstr(pwszContainer, &path, false)) return E_INVALIDARG;
        if (path.empty()) {
            if (!node_->children.empty()) return E_INVALIDARG; /* only leaf containers accept L"" */
            auto *obj = new (std::nothrow) DxDiagContainerObj(node_);
            if (!obj) return E_OUTOFMEMORY;
            *ppInstance = obj;
            return S_OK;
        }

        std::shared_ptr<DxDiagNode> cur = node_;
        size_t pos = 0;
        while (pos < path.size()) {
            size_t dot = path.find(u'.', pos);
            std::u16string seg = (dot == std::u16string::npos) ? path.substr(pos) : path.substr(pos, dot - pos);
            std::shared_ptr<DxDiagNode> next;
            for (const auto &ch : cur->children) {
                if (ascii_ieq(ch->name, seg)) { next = ch; break; }
            }
            if (!next) return E_INVALIDARG;
            cur = std::move(next);
            if (dot == std::u16string::npos) break;
            pos = dot + 1;
        }

        auto *obj = new (std::nothrow) DxDiagContainerObj(cur);
        if (!obj) return E_OUTOFMEMORY;
        *ppInstance = obj;
        return S_OK;
    }

    HRESULT WINAPI GetNumberOfProps(DWORD *pdwCount) override
    {
        if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(DWORD))) return E_INVALIDARG;
        *pdwCount = (DWORD)node_->props.size();
        return S_OK;
    }

    HRESULT WINAPI EnumPropNames(DWORD dwIndex, WCHAR *pwszPropName, DWORD cchPropName) override
    {
        if (!pwszPropName || cchPropName == 0) return E_INVALIDARG;
        if (dwIndex >= node_->props.size()) return E_INVALIDARG;
        return write_wstr_buf(node_->props[dwIndex].name, pwszPropName, cchPropName, DXDIAG_E_INSUFFICIENT_BUF_);
    }

    HRESULT WINAPI GetProp(const WCHAR *pwszPropName, VARIANT *pvarProp) override
    {
        if (!pvarProp || !tt_mem_writable(pvarProp, sizeof(VARIANT))) return E_INVALIDARG;
        std::u16string key;
        if (!safe_read_wstr(pwszPropName, &key, false) || key.empty()) return E_INVALIDARG;
        for (const auto &p : node_->props) {
            if (ascii_ieq(p.name, key)) {
                tt_VariantInit(pvarProp);
                if (p.vt == VT_BSTR) {
                    BSTR b = alloc_bstr(p.str_val);
                    if (!b) return E_OUTOFMEMORY;
                    pvarProp->vt = VT_BSTR;
                    pvarProp->bstrVal = b;
                } else if (p.vt == VT_UI4) {
                    pvarProp->vt = VT_UI4;
                    pvarProp->ulVal = p.ui4_val;
                } else if (p.vt == VT_I4) {
                    pvarProp->vt = VT_I4;
                    pvarProp->lVal = p.i4_val;
                } else if (p.vt == VT_BOOL) {
                    pvarProp->vt = VT_BOOL;
                    pvarProp->boolVal = p.bool_val ? VARIANT_TRUE : VARIANT_FALSE;
                }
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
};

class DxDiagProviderObj final : public tt::Com<DxDiagProviderObj, IDxDiagProvider_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool initialized_ = false;
    std::shared_ptr<DxDiagNode> root_;
public:
    ~DxDiagProviderObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDxDiagProvider_) {
            AddRef();
            *out = static_cast<IDxDiagProvider_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Initialize(DXDIAG_INIT_PARAMS_ *pParams) override
    {
        if (!pParams || !tt_mem_readable(pParams, sizeof(DXDIAG_INIT_PARAMS_))) return E_POINTER;
        if (pParams->dwSize != sizeof(DXDIAG_INIT_PARAMS_) ||
            pParams->dwDxDiagHeaderVersion != DXDIAG_DX9_SDK_VERSION_ ||
            pParams->pReserved != nullptr) {
            return E_INVALIDARG;
        }
        auto tree = build_dxdiag_tree();
        pthread_mutex_lock(&mu_);
        root_ = std::move(tree);
        initialized_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI GetRootContainer(IDxDiagContainer_ **ppInstance) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::shared_ptr<DxDiagNode> r = root_;
        pthread_mutex_unlock(&mu_);
        if (!init || !r) return CO_E_NOTINITIALIZED_;
        if (!ppInstance || !tt_mem_writable(ppInstance, sizeof(IDxDiagContainer_ *))) return E_INVALIDARG;
        *ppInstance = nullptr;
        auto *obj = new (std::nothrow) DxDiagContainerObj(std::move(r));
        if (!obj) return E_OUTOFMEMORY;
        *ppInstance = obj;
        return S_OK;
    }
};

/* ================================================================== 2. gameux (GameExplorer, GameStatistics) */

enum GAME_INSTALL_SCOPE_ : DWORD {
    GIS_NOT_INSTALLED_ = 1,
    GIS_CURRENT_USER_  = 2,
    GIS_ALL_USERS_     = 3,
};

enum GAMESTATS_OPEN_TYPE_ : DWORD {
    GAMESTATS_OPEN_OPENORCREATE_ = 0,
    GAMESTATS_OPEN_OPENONLY_     = 1,
};

enum GAMESTATS_OPEN_RESULT_ : DWORD {
    GAMESTATS_OPEN_CREATED_ = 0,
    GAMESTATS_OPEN_OPENED_  = 1,
};

struct IGameExplorer_ : IUnknown {
    virtual HRESULT WINAPI AddGame(BSTR sGDFBinaryPath, BSTR sInstallDirectory,
                                   DWORD installScope, GUID *pguidInstanceID) = 0;
    virtual HRESULT WINAPI RemoveGame(GUID instanceID) = 0;
    virtual HRESULT WINAPI UpdateGame(GUID instanceID) = 0;
    virtual HRESULT WINAPI VerifyAccess(BSTR sGDFBinaryPath, BOOL *pHasAccess) = 0;
};

struct IGameExplorer2_ : IUnknown {
    virtual HRESULT WINAPI InstallGame(const WCHAR *binaryGDFPath, const WCHAR *installDirectory,
                                       DWORD installScope) = 0;
    virtual HRESULT WINAPI UninstallGame(const WCHAR *binaryGDFPath) = 0;
    virtual HRESULT WINAPI CheckAccess(const WCHAR *binaryGDFPath, BOOL *pHasAccess) = 0;
};

struct IGameStatistics_ : IUnknown {
    virtual HRESULT WINAPI GetMaxCategoryLength(UINT *cch) = 0;
    virtual HRESULT WINAPI GetMaxNameLength(UINT *cch) = 0;
    virtual HRESULT WINAPI GetMaxValueLength(UINT *cch) = 0;
    virtual HRESULT WINAPI GetMaxCategories(WORD *pMax) = 0;
    virtual HRESULT WINAPI GetMaxStatsPerCategory(WORD *pMax) = 0;
    virtual HRESULT WINAPI SetCategoryTitle(WORD categoryIndex, const WCHAR *title) = 0;
    virtual HRESULT WINAPI GetCategoryTitle(WORD categoryIndex, WCHAR **pTitle) = 0;
    virtual HRESULT WINAPI GetStatistic(WORD categoryIndex, WORD statIndex, WCHAR **pName, WCHAR **pValue) = 0;
    virtual HRESULT WINAPI SetStatistic(WORD categoryIndex, WORD statIndex, const WCHAR *name, const WCHAR *value) = 0;
    virtual HRESULT WINAPI Save(BOOL trackChanges) = 0;
    virtual HRESULT WINAPI SetLastPlayedCategory(UINT categoryIndex) = 0;
    virtual HRESULT WINAPI GetLastPlayedCategory(UINT *pCategoryIndex) = 0;
};

struct IGameStatisticsMgr_ : IUnknown {
    virtual HRESULT WINAPI GetGameStatistics(const WCHAR *GDFBinaryPath, DWORD openType,
                                             DWORD *pOpenResult, IGameStatistics_ **ppiStats) = 0;
    virtual HRESULT WINAPI RemoveGameStatistics(const WCHAR *GDFBinaryPath) = 0;
};

struct InstalledGameRec {
    GUID instance_id;
    std::u16string gdf_path;
    std::u16string install_dir;
    DWORD scope;
};

static pthread_mutex_t g_gameux_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<InstalledGameRec> g_installed_games;

struct GameStatEntry {
    std::u16string name;
    std::u16string value;
};
struct GameStatCategory {
    std::u16string title;
    GameStatEntry stats[10];
};
struct GameStatsData {
    std::u16string gdf_path;
    std::u16string stats_file;
    GameStatCategory categories[10];
    UINT last_played = 0;
};
static std::vector<std::shared_ptr<GameStatsData>> g_game_stats_store;

static std::u16string gameux_extract_gdf_guid(const std::u16string &gdf_path)
{
    using fn_load_ex = HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD);
    using fn_free_lib = BOOL (WINAPI *)(HMODULE);
    using fn_find_res = HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *);
    using fn_load_res = HANDLE (WINAPI *)(HMODULE, HANDLE);
    using fn_lock_res = const void *(WINAPI *)(HANDLE);
    using fn_size_res = DWORD (WINAPI *)(HMODULE, HANDLE);
    auto pLoad = lookup_fn<fn_load_ex>("kernel32", "LoadLibraryExW");
    auto pFree = lookup_fn<fn_free_lib>("kernel32", "FreeLibrary");
    auto pFind = lookup_fn<fn_find_res>("kernel32", "FindResourceW");
    auto pLRes = lookup_fn<fn_load_res>("kernel32", "LoadResource");
    auto pLock = lookup_fn<fn_lock_res>("kernel32", "LockResource");
    auto pSize = lookup_fn<fn_size_res>("kernel32", "SizeofResource");
    if (!pLoad || !pFree || !pFind || !pLRes || !pLock || !pSize) return {};
    HMODULE hm = pLoad((const WCHAR *)gdf_path.c_str(), nullptr, 2 /* LOAD_LIBRARY_AS_DATAFILE */);
    if (!hm) return {};
    std::u16string out;
    HANDLE hr = pFind(hm, (const WCHAR *)u"__GDF_XML", (const WCHAR *)u"DATA");
    if (hr) {
        DWORD sz = pSize(hm, hr);
        HANDLE hg = pLRes(hm, hr);
        const BYTE *p = hg ? (const BYTE *)pLock(hg) : nullptr;
        if (p && sz >= 38 && sz <= (4u << 20)) {
            std::string ascii;
            bool utf16 = (sz >= 2 && ((p[0] == 0xFF && p[1] == 0xFE) || (p[0] == '<' && p[1] == 0)));
            if (utf16) {
                size_t start = (p[0] == 0xFF && p[1] == 0xFE) ? 2 : 0;
                ascii.reserve((sz - start) / 2);
                for (size_t i = start; i + 1 < sz; i += 2) {
                    uint16_t ch = (uint16_t)p[i] | ((uint16_t)p[i + 1] << 8);
                    ascii.push_back(ch < 0x80 ? (char)ch : '?');
                }
            } else {
                ascii.assign((const char *)p, sz);
            }
            for (char &c : ascii) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            size_t pos = ascii.find("gameid");
            if (pos != std::string::npos) {
                size_t br = ascii.find('{', pos);
                if (br != std::string::npos && br + 38 <= ascii.size() && ascii[br + 37] == '}') {
                    bool ok_guid = true;
                    for (size_t i = 1; i < 37; i++) {
                        char c = ascii[br + i];
                        if (i == 9 || i == 14 || i == 19 || i == 24) {
                            if (c != '-') { ok_guid = false; break; }
                        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                            ok_guid = false; break;
                        }
                    }
                    if (ok_guid) {
                        out.reserve(38);
                        for (size_t i = 0; i < 38; i++) {
                            char c = ascii[br + i];
                            if (c >= 'a' && c <= 'f') c = (char)(c - 32);
                            out.push_back((char16_t)(unsigned char)c);
                        }
                    }
                }
            }
        }
    }
    pFree(hm);
    return out;
}

static std::u16string gameux_build_stats_path(const std::u16string &gdf_path)
{
    std::u16string guid = gameux_extract_gdf_guid(gdf_path);
    if (guid.empty()) return {};
    using fn_shgfp = HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, WCHAR *);
    auto pShgfp = lookup_fn<fn_shgfp>("shell32", "SHGetFolderPathW");
    WCHAR base[MAX_PATH] = {};
    if (!pShgfp || pShgfp(nullptr, 0x001C /* CSIDL_LOCAL_APPDATA */, nullptr, 0, base) != S_OK || !base[0])
        return {};
    std::u16string p((const char16_t *)base);
    if (!p.empty() && p.back() != u'\\') p.push_back(u'\\');
    p += u"Microsoft\\Windows\\GameExplorer\\GameStatistics\\";
    p += guid;
    p.push_back(u'\\');
    p += guid;
    p += u".gamestats";
    return p;
}

static std::string gameux_xml_escape(const std::u16string &s)
{
    std::string u8 = tt_u16_to_utf8(s);
    std::string out;
    out.reserve(u8.size() + 16);
    for (char c : u8) {
        switch (c) {
        case '&':  out += "&amp;"; break;
        case '<':  out += "&lt;"; break;
        case '>':  out += "&gt;"; break;
        case '"':  out += "&quot;"; break;
        case '\'': out += "&apos;"; break;
        default:   out.push_back(c); break;
        }
    }
    return out;
}

static std::u16string gameux_xml_unescape(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '&') {
            size_t semi = s.find(';', i + 1);
            if (semi != std::string::npos && semi - i <= 10) {
                std::string ent = s.substr(i + 1, semi - i - 1);
                if (ent == "amp")       { out.push_back('&');  i = semi; continue; }
                if (ent == "lt")        { out.push_back('<');  i = semi; continue; }
                if (ent == "gt")        { out.push_back('>');  i = semi; continue; }
                if (ent == "quot")      { out.push_back('"');  i = semi; continue; }
                if (ent == "apos")      { out.push_back('\''); i = semi; continue; }
            }
        }
        out.push_back(s[i]);
    }
    return tt_utf8_to_u16(out);
}

static std::string gameux_serialize_stats(const GameStatsData &d)
{
    std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
    xml += "<GameStatistics lastPlayed=\"" + std::to_string(d.last_played) + "\">\r\n";
    for (WORD c = 0; c < 10; c++) {
        bool any = !d.categories[c].title.empty();
        for (WORD s = 0; s < 10 && !any; s++)
            if (!d.categories[c].stats[s].name.empty()) any = true;
        if (!any) continue;
        xml += "  <Category index=\"" + std::to_string(c) + "\" title=\"" + gameux_xml_escape(d.categories[c].title) + "\">\r\n";
        for (WORD s = 0; s < 10; s++) {
            if (d.categories[c].stats[s].name.empty()) continue;
            xml += "    <Statistic index=\"" + std::to_string(s) + "\" name=\"" +
                   gameux_xml_escape(d.categories[c].stats[s].name) + "\" value=\"" +
                   gameux_xml_escape(d.categories[c].stats[s].value) + "\" />\r\n";
        }
        xml += "  </Category>\r\n";
    }
    xml += "</GameStatistics>\r\n";
    return xml;
}

static bool gameux_xml_attr(const std::string &tag, const char *attr, std::string &val)
{
    std::string pat = std::string(" ") + attr + "=\"";
    size_t p = tag.find(pat);
    if (p == std::string::npos) return false;
    p += pat.size();
    size_t q = tag.find('"', p);
    if (q == std::string::npos) return false;
    val = tag.substr(p, q - p);
    return true;
}

static bool gameux_load_stats_file(const std::u16string &sfile, GameStatsData &out)
{
    if (sfile.empty()) return false;
    using fn_cf = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    using fn_rf = BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *);
    using fn_ch = BOOL (WINAPI *)(HANDLE);
    auto pCf = lookup_fn<fn_cf>("kernel32", "CreateFileW");
    auto pRf = lookup_fn<fn_rf>("kernel32", "ReadFile");
    auto pCh = lookup_fn<fn_ch>("kernel32", "CloseHandle");
    if (!pCf || !pRf || !pCh) return false;
    HANDLE h = pCf((const WCHAR *)sfile.c_str(), 0x80000000u /* GENERIC_READ */,
                   3 /* FILE_SHARE_READ|WRITE */, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (!h || h == (HANDLE)(LONG_PTR)-1) return false;
    std::string raw;
    char buf[4096];
    DWORD got = 0;
    while (raw.size() < (256u << 10) && pRf(h, buf, sizeof buf, &got, nullptr) && got > 0)
        raw.append(buf, got);
    pCh(h);
    std::string text;
    if (raw.size() >= 2 && ((uint8_t)raw[0] == 0xFF && (uint8_t)raw[1] == 0xFE)) {
        std::u16string u16;
        u16.reserve((raw.size() - 2) / 2);
        for (size_t i = 2; i + 1 < raw.size(); i += 2)
            u16.push_back((char16_t)((uint8_t)raw[i] | ((uint8_t)raw[i + 1] << 8)));
        text = tt_u16_to_utf8(u16);
    } else {
        text = std::move(raw);
    }
    int cur_cat = -1;
    for (size_t pos = 0; pos < text.size(); ) {
        size_t lt = text.find('<', pos);
        if (lt == std::string::npos) break;
        size_t gt = text.find('>', lt + 1);
        if (gt == std::string::npos) break;
        std::string tag = text.substr(lt + 1, gt - lt - 1);
        pos = gt + 1;
        std::string v;
        if (!tag.compare(0, 14, "GameStatistics")) {
            if (gameux_xml_attr(tag, "lastPlayed", v)) {
                unsigned long lp = strtoul(v.c_str(), nullptr, 10);
                if (lp < 10) out.last_played = (UINT)lp;
            }
        } else if (!tag.compare(0, 8, "Category")) {
            cur_cat = -1;
            if (gameux_xml_attr(tag, "index", v)) {
                unsigned long ci = strtoul(v.c_str(), nullptr, 10);
                if (ci < 10) {
                    cur_cat = (int)ci;
                    if (gameux_xml_attr(tag, "title", v) || gameux_xml_attr(tag, "name", v)) {
                        std::u16string t = gameux_xml_unescape(v);
                        if (t.size() > 60) t.resize(60);
                        out.categories[ci].title = std::move(t);
                    }
                }
            }
        } else if (!tag.compare(0, 9, "/Category")) {
            cur_cat = -1;
        } else if (!tag.compare(0, 9, "Statistic") && cur_cat >= 0 && cur_cat < 10) {
            if (gameux_xml_attr(tag, "index", v)) {
                unsigned long si = strtoul(v.c_str(), nullptr, 10);
                if (si < 10) {
                    std::string nm, vl;
                    if (gameux_xml_attr(tag, "name", nm)) {
                        std::u16string un = gameux_xml_unescape(nm);
                        if (un.size() > 30) un.resize(30);
                        out.categories[cur_cat].stats[si].name = std::move(un);
                    }
                    if (gameux_xml_attr(tag, "value", vl)) {
                        std::u16string uv = gameux_xml_unescape(vl);
                        if (uv.size() > 30) uv.resize(30);
                        out.categories[cur_cat].stats[si].value = std::move(uv);
                    }
                }
            }
        }
    }
    return true;
}

static void gameux_ensure_dirs(const std::u16string &file_path)
{
    using fn_mkdir = BOOL (WINAPI *)(const WCHAR *, void *);
    auto pMkdir = lookup_fn<fn_mkdir>("kernel32", "CreateDirectoryW");
    if (!pMkdir) return;
    for (size_t i = 3; i < file_path.size(); i++) {
        if (file_path[i] == u'\\') {
            std::u16string sub = file_path.substr(0, i);
            pMkdir((const WCHAR *)sub.c_str(), nullptr);
        }
    }
}

class GameExplorerObj final : public tt::Com<GameExplorerObj, IGameExplorer_> {
    class Explorer2TearOff final : public IGameExplorer2_ {
        GameExplorerObj *p_;
    public:
        explicit Explorer2TearOff(GameExplorerObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI InstallGame(const WCHAR *binaryGDFPath, const WCHAR *installDirectory, DWORD installScope) override
        {
            std::u16string gdf, dir;
            if (!safe_read_wstr(binaryGDFPath, &gdf, false) || gdf.empty()) return E_INVALIDARG;
            if (!safe_read_wstr(installDirectory, &dir, true)) return E_INVALIDARG;
            if (installScope != GIS_CURRENT_USER_ && installScope != GIS_ALL_USERS_) return E_INVALIDARG;
            pthread_mutex_lock(&g_gameux_mu);
            bool found = false;
            for (auto &rec : g_installed_games) {
                if (ascii_ieq(rec.gdf_path, gdf)) {
                    rec.install_dir = dir;
                    rec.scope = installScope;
                    found = true;
                    break;
                }
            }
            if (!found) {
                g_installed_games.push_back(InstalledGameRec{ make_unique_guid(), gdf, dir, installScope });
            }
            pthread_mutex_unlock(&g_gameux_mu);
            return S_OK;
        }
        HRESULT WINAPI UninstallGame(const WCHAR *binaryGDFPath) override
        {
            std::u16string gdf;
            if (!safe_read_wstr(binaryGDFPath, &gdf, false) || gdf.empty()) return E_INVALIDARG;
            pthread_mutex_lock(&g_gameux_mu);
            for (auto it = g_installed_games.begin(); it != g_installed_games.end(); ++it) {
                if (ascii_ieq(it->gdf_path, gdf)) { g_installed_games.erase(it); break; }
            }
            pthread_mutex_unlock(&g_gameux_mu);
            return S_OK;
        }
        HRESULT WINAPI CheckAccess(const WCHAR *binaryGDFPath, BOOL *pHasAccess) override
        {
            if (!pHasAccess || !tt_mem_writable(pHasAccess, sizeof(BOOL))) return E_INVALIDARG;
            std::u16string gdf;
            if (!safe_read_wstr(binaryGDFPath, &gdf, false) || gdf.empty()) {
                *pHasAccess = FALSE;
                return E_INVALIDARG;
            }
            *pHasAccess = TRUE;
            return S_OK;
        }
    };

    Explorer2TearOff v2_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IGameExplorer_) {
            AddRef(); *out = static_cast<IGameExplorer_ *>(this); return S_OK;
        }
        if (*riid == IID_IGameExplorer2_) {
            AddRef(); *out = static_cast<IGameExplorer2_ *>(&v2_); return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI AddGame(BSTR sGDFBinaryPath, BSTR sInstallDirectory,
                           DWORD installScope, GUID *pguidInstanceID) override
    {
        if (!pguidInstanceID || !tt_mem_writable(pguidInstanceID, sizeof(GUID))) return E_INVALIDARG;
        std::u16string gdf, dir;
        if (!safe_read_wstr(sGDFBinaryPath, &gdf, false) || gdf.empty()) return E_INVALIDARG;
        if (!safe_read_wstr(sInstallDirectory, &dir, true)) return E_INVALIDARG;
        if (installScope != GIS_CURRENT_USER_ && installScope != GIS_ALL_USERS_) return E_INVALIDARG;

        GUID zero{};
        GUID id = *pguidInstanceID;
        if (id == zero) id = make_unique_guid();
        *pguidInstanceID = id;

        pthread_mutex_lock(&g_gameux_mu);
        bool updated = false;
        for (auto &rec : g_installed_games) {
            if (rec.instance_id == id) {
                rec.gdf_path = gdf;
                rec.install_dir = dir;
                rec.scope = installScope;
                updated = true;
                break;
            }
        }
        if (!updated) g_installed_games.push_back(InstalledGameRec{ id, gdf, dir, installScope });
        pthread_mutex_unlock(&g_gameux_mu);
        return S_OK;
    }

    HRESULT WINAPI RemoveGame(GUID instanceID) override
    {
        pthread_mutex_lock(&g_gameux_mu);
        bool removed = false;
        for (auto it = g_installed_games.begin(); it != g_installed_games.end(); ++it) {
            if (it->instance_id == instanceID) { g_installed_games.erase(it); removed = true; break; }
        }
        pthread_mutex_unlock(&g_gameux_mu);
        return removed ? S_OK : E_FAIL;
    }

    HRESULT WINAPI UpdateGame(GUID instanceID) override
    {
        pthread_mutex_lock(&g_gameux_mu);
        bool found = false;
        for (const auto &rec : g_installed_games) {
            if (rec.instance_id == instanceID) { found = true; break; }
        }
        pthread_mutex_unlock(&g_gameux_mu);
        return found ? S_OK : E_FAIL;
    }

    HRESULT WINAPI VerifyAccess(BSTR sGDFBinaryPath, BOOL *pHasAccess) override
    {
        if (!pHasAccess || !tt_mem_writable(pHasAccess, sizeof(BOOL))) return E_INVALIDARG;
        std::u16string gdf;
        if (!safe_read_wstr(sGDFBinaryPath, &gdf, false) || gdf.empty()) {
            *pHasAccess = FALSE;
            return E_INVALIDARG;
        }
        *pHasAccess = TRUE;
        return S_OK;
    }
};

class GameStatisticsObj final : public tt::Com<GameStatisticsObj, IGameStatistics_> {
    std::shared_ptr<GameStatsData> saved_;
    GameStatsData local_;
    static constexpr UINT kMaxCatLen = 60;
    static constexpr UINT kMaxNameLen = 30;
    static constexpr UINT kMaxValLen = 30;
    static constexpr WORD kMaxCats = 10;
    static constexpr WORD kMaxStats = 10;
public:
    explicit GameStatisticsObj(std::shared_ptr<GameStatsData> d) : saved_(std::move(d))
    {
        pthread_mutex_lock(&g_gameux_mu);
        local_ = *saved_;
        pthread_mutex_unlock(&g_gameux_mu);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IGameStatistics_) {
            AddRef(); *out = static_cast<IGameStatistics_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetMaxCategoryLength(UINT *cch) override
    {
        if (!cch || !tt_mem_writable(cch, sizeof(UINT))) return E_INVALIDARG;
        *cch = kMaxCatLen;
        return S_OK;
    }
    HRESULT WINAPI GetMaxNameLength(UINT *cch) override
    {
        if (!cch || !tt_mem_writable(cch, sizeof(UINT))) return E_INVALIDARG;
        *cch = kMaxNameLen;
        return S_OK;
    }
    HRESULT WINAPI GetMaxValueLength(UINT *cch) override
    {
        if (!cch || !tt_mem_writable(cch, sizeof(UINT))) return E_INVALIDARG;
        *cch = kMaxValLen;
        return S_OK;
    }
    HRESULT WINAPI GetMaxCategories(WORD *pMax) override
    {
        if (!pMax || !tt_mem_writable(pMax, sizeof(WORD))) return E_INVALIDARG;
        *pMax = kMaxCats;
        return S_OK;
    }
    HRESULT WINAPI GetMaxStatsPerCategory(WORD *pMax) override
    {
        if (!pMax || !tt_mem_writable(pMax, sizeof(WORD))) return E_INVALIDARG;
        *pMax = kMaxStats;
        return S_OK;
    }
    HRESULT WINAPI SetCategoryTitle(WORD categoryIndex, const WCHAR *title) override
    {
        if (categoryIndex >= kMaxCats) return E_INVALIDARG;
        std::u16string t;
        if (!safe_read_wstr(title, &t, true)) return E_INVALIDARG;
        bool trunc = t.size() > kMaxCatLen;
        if (trunc) t.resize(kMaxCatLen);
        pthread_mutex_lock(&g_gameux_mu);
        local_.categories[categoryIndex].title = t;
        pthread_mutex_unlock(&g_gameux_mu);
        return trunc ? S_FALSE : S_OK;
    }
    HRESULT WINAPI GetCategoryTitle(WORD categoryIndex, WCHAR **pTitle) override
    {
        if (!pTitle || !tt_mem_writable(pTitle, sizeof(WCHAR *))) return E_INVALIDARG;
        *pTitle = nullptr;
        if (categoryIndex >= kMaxCats) return E_INVALIDARG;
        pthread_mutex_lock(&g_gameux_mu);
        std::u16string t = local_.categories[categoryIndex].title;
        pthread_mutex_unlock(&g_gameux_mu);
        if (t.empty()) return S_OK;
        WCHAR *p = alloc_cotask_wstr(t);
        if (!p) return E_OUTOFMEMORY;
        *pTitle = p;
        return S_OK;
    }
    HRESULT WINAPI GetStatistic(WORD categoryIndex, WORD statIndex, WCHAR **pName, WCHAR **pValue) override
    {
        if (categoryIndex >= kMaxCats || statIndex >= kMaxStats) return E_INVALIDARG;
        if (pName && !tt_mem_writable(pName, sizeof(WCHAR *))) return E_POINTER;
        if (pValue && !tt_mem_writable(pValue, sizeof(WCHAR *))) return E_POINTER;
        if (pName) *pName = nullptr;
        if (pValue) *pValue = nullptr;
        pthread_mutex_lock(&g_gameux_mu);
        std::u16string nm = local_.categories[categoryIndex].stats[statIndex].name;
        std::u16string vl = local_.categories[categoryIndex].stats[statIndex].value;
        pthread_mutex_unlock(&g_gameux_mu);
        WCHAR *pn = nullptr, *pv = nullptr;
        if (pName && !nm.empty()) {
            pn = alloc_cotask_wstr(nm);
            if (!pn) return E_OUTOFMEMORY;
        }
        if (pValue && !vl.empty()) {
            pv = alloc_cotask_wstr(vl);
            if (!pv) { if (pn) tt_CoTaskMemFree(pn); return E_OUTOFMEMORY; }
        }
        if (pName) *pName = pn;
        if (pValue) *pValue = pv;
        return S_OK;
    }
    HRESULT WINAPI SetStatistic(WORD categoryIndex, WORD statIndex, const WCHAR *name, const WCHAR *value) override
    {
        if (categoryIndex >= kMaxCats || statIndex >= kMaxStats) return E_INVALIDARG;
        if (!name) {
            pthread_mutex_lock(&g_gameux_mu);
            local_.categories[categoryIndex].stats[statIndex].name.clear();
            local_.categories[categoryIndex].stats[statIndex].value.clear();
            pthread_mutex_unlock(&g_gameux_mu);
            return S_FALSE;
        }
        std::u16string nm, vl;
        if (!safe_read_wstr(name, &nm, false) || !safe_read_wstr(value, &vl, true)) return E_INVALIDARG;
        bool trunc = (nm.size() > kMaxNameLen) || (vl.size() > kMaxValLen);
        if (nm.size() > kMaxNameLen) nm.resize(kMaxNameLen);
        if (vl.size() > kMaxValLen) vl.resize(kMaxValLen);
        pthread_mutex_lock(&g_gameux_mu);
        local_.categories[categoryIndex].stats[statIndex].name = nm;
        local_.categories[categoryIndex].stats[statIndex].value = vl;
        pthread_mutex_unlock(&g_gameux_mu);
        return trunc ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Save(BOOL) override
    {
        GameStatsData snap;
        std::u16string sfile;
        pthread_mutex_lock(&g_gameux_mu);
        snap = local_;
        sfile = saved_->stats_file;
        pthread_mutex_unlock(&g_gameux_mu);
        if (!sfile.empty()) {
            gameux_ensure_dirs(sfile);
            std::string xml = gameux_serialize_stats(snap);
            DWORD err = tt_save_file((const WCHAR *)sfile.c_str(), xml.data(), xml.size(), 3, false);
            if (err) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        pthread_mutex_lock(&g_gameux_mu);
        snap.stats_file = saved_->stats_file;
        *saved_ = std::move(snap);
        pthread_mutex_unlock(&g_gameux_mu);
        return S_OK;
    }
    HRESULT WINAPI SetLastPlayedCategory(UINT categoryIndex) override
    {
        if (categoryIndex >= kMaxCats) return E_INVALIDARG;
        pthread_mutex_lock(&g_gameux_mu);
        local_.last_played = categoryIndex;
        pthread_mutex_unlock(&g_gameux_mu);
        return S_OK;
    }
    HRESULT WINAPI GetLastPlayedCategory(UINT *pCategoryIndex) override
    {
        if (!pCategoryIndex || !tt_mem_writable(pCategoryIndex, sizeof(UINT))) return E_INVALIDARG;
        *pCategoryIndex = tt::locked_copy(g_gameux_mu, local_.last_played);
        return S_OK;
    }
};

class GameStatisticsMgrObj final : public tt::Com<GameStatisticsMgrObj, IGameStatisticsMgr_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IGameStatisticsMgr_) {
            AddRef(); *out = static_cast<IGameStatisticsMgr_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetGameStatistics(const WCHAR *GDFBinaryPath, DWORD openType,
                                     DWORD *pOpenResult, IGameStatistics_ **ppiStats) override
    {
        if (!ppiStats || !tt_mem_writable(ppiStats, sizeof(IGameStatistics_ *))) return E_INVALIDARG;
        *ppiStats = nullptr;
        if (pOpenResult && !tt_mem_writable(pOpenResult, sizeof(DWORD))) return E_POINTER;
        std::u16string gdf;
        if (!safe_read_wstr(GDFBinaryPath, &gdf, false) || gdf.empty()) return E_INVALIDARG;
        if (openType != GAMESTATS_OPEN_OPENORCREATE_ && openType != GAMESTATS_OPEN_OPENONLY_) return E_INVALIDARG;

        std::shared_ptr<GameStatsData> found;
        DWORD result = GAMESTATS_OPEN_OPENED_;
        pthread_mutex_lock(&g_gameux_mu);
        for (const auto &s : g_game_stats_store) {
            if (ascii_ieq(s->gdf_path, gdf)) { found = s; break; }
        }
        pthread_mutex_unlock(&g_gameux_mu);
        if (!found) {
            std::u16string sfile = gameux_build_stats_path(gdf);
            auto loaded = std::make_shared<GameStatsData>();
            loaded->gdf_path = gdf;
            loaded->stats_file = sfile;
            bool on_disk = gameux_load_stats_file(sfile, *loaded);
            if (!on_disk && openType == GAMESTATS_OPEN_OPENONLY_)
                return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
            pthread_mutex_lock(&g_gameux_mu);
            for (const auto &s : g_game_stats_store) {
                if (ascii_ieq(s->gdf_path, gdf)) { found = s; break; }
            }
            if (!found) {
                found = std::move(loaded);
                g_game_stats_store.push_back(found);
                result = on_disk ? GAMESTATS_OPEN_OPENED_ : GAMESTATS_OPEN_CREATED_;
            }
            pthread_mutex_unlock(&g_gameux_mu);
        }

        auto *obj = new (std::nothrow) GameStatisticsObj(std::move(found));
        if (!obj) return E_OUTOFMEMORY;
        if (pOpenResult) *pOpenResult = result;
        *ppiStats = obj;
        return S_OK;
    }

    HRESULT WINAPI RemoveGameStatistics(const WCHAR *GDFBinaryPath) override
    {
        std::u16string gdf;
        if (!safe_read_wstr(GDFBinaryPath, &gdf, false) || gdf.empty()) return E_INVALIDARG;
        std::u16string sfile;
        pthread_mutex_lock(&g_gameux_mu);
        for (auto it = g_game_stats_store.begin(); it != g_game_stats_store.end(); ++it) {
            if (ascii_ieq((*it)->gdf_path, gdf)) { sfile = (*it)->stats_file; g_game_stats_store.erase(it); break; }
        }
        pthread_mutex_unlock(&g_gameux_mu);
        if (sfile.empty()) sfile = gameux_build_stats_path(gdf);
        if (!sfile.empty()) {
            using fn_del = BOOL (WINAPI *)(const WCHAR *);
            if (auto pDel = lookup_fn<fn_del>("kernel32", "DeleteFileW"))
                pDel((const WCHAR *)sfile.c_str());
        }
        return S_OK;
    }
};

/* ================================================================== 3. wuapi (5 classes) */

struct IAutomaticUpdatesSettings_ : IDispatch {
    virtual HRESULT WINAPI get_NotificationLevel(LONG *retval) = 0;
    virtual HRESULT WINAPI put_NotificationLevel(LONG value) = 0;
    virtual HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI get_Required(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI get_ScheduledInstallationDay(LONG *retval) = 0;
    virtual HRESULT WINAPI put_ScheduledInstallationDay(LONG value) = 0;
    virtual HRESULT WINAPI get_ScheduledInstallationTime(LONG *retval) = 0;
    virtual HRESULT WINAPI put_ScheduledInstallationTime(LONG value) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI Save() = 0;
};

struct IAutomaticUpdates_ : IDispatch {
    virtual HRESULT WINAPI DetectNow() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI ShowSettingsDialog() = 0;
    virtual HRESULT WINAPI get_Settings(IAutomaticUpdatesSettings_ **retval) = 0;
    virtual HRESULT WINAPI get_ServiceEnabled(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI EnableService() = 0;
};

struct ISystemInformation_ : IDispatch {
    virtual HRESULT WINAPI get_OemHardwareSupportLink(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_RebootRequired(VARIANT_BOOL *retval) = 0;
};

struct IWindowsUpdateAgentInfo_ : IDispatch {
    virtual HRESULT WINAPI GetInfo(VARIANT varInfoIdentifier, VARIANT *retval) = 0;
};

struct IInstallationResult_ : IDispatch {
    virtual HRESULT WINAPI get_HResult(LONG *retval) = 0;
    virtual HRESULT WINAPI get_RebootRequired(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI get_ResultCode(LONG *retval) = 0;
    virtual HRESULT WINAPI GetUpdateResult(LONG updateIndex, IUnknown **retval) = 0;
};

struct IUpdateInstaller_ : IDispatch {
    virtual HRESULT WINAPI get_ClientApplicationID(BSTR *retval) = 0;
    virtual HRESULT WINAPI put_ClientApplicationID(BSTR value) = 0;
    virtual HRESULT WINAPI get_IsForced(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_IsForced(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ParentHwnd(HANDLE *retval) = 0;
    virtual HRESULT WINAPI put_ParentHwnd(HANDLE value) = 0;
    virtual HRESULT WINAPI put_ParentWindow(IUnknown *value) = 0;
    virtual HRESULT WINAPI get_ParentWindow(IUnknown **retval) = 0;
    virtual HRESULT WINAPI get_Updates(IUnknown **retval) = 0;
    virtual HRESULT WINAPI put_Updates(IUnknown *value) = 0;
    virtual HRESULT WINAPI BeginInstall(IUnknown *onProgressChanged, IUnknown *onCompleted,
                                        VARIANT state, IUnknown **retval) = 0;
    virtual HRESULT WINAPI BeginUninstall(IUnknown *onProgressChanged, IUnknown *onCompleted,
                                          VARIANT state, IUnknown **retval) = 0;
    virtual HRESULT WINAPI EndInstall(IUnknown *value, IInstallationResult_ **retval) = 0;
    virtual HRESULT WINAPI EndUninstall(IUnknown *value, IInstallationResult_ **retval) = 0;
    virtual HRESULT WINAPI Install(IInstallationResult_ **retval) = 0;
    virtual HRESULT WINAPI RunWizard(BSTR dialogTitle, IInstallationResult_ **retval) = 0;
    virtual HRESULT WINAPI get_IsBusy(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI Uninstall(IInstallationResult_ **retval) = 0;
    virtual HRESULT WINAPI get_AllowSourcePrompts(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_AllowSourcePrompts(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_RebootRequiredBeforeInstallation(VARIANT_BOOL *retval) = 0;
};

struct ISearchResult_ : IDispatch {
    virtual HRESULT WINAPI get_ResultCode(LONG *retval) = 0;
    virtual HRESULT WINAPI get_RootCategories(IUnknown **retval) = 0;
    virtual HRESULT WINAPI get_Updates(IUnknown **retval) = 0;
    virtual HRESULT WINAPI get_Warnings(IUnknown **retval) = 0;
};

struct IUpdateSearcher_ : IDispatch {
    virtual HRESULT WINAPI get_CanAutomaticallyUpgradeService(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_CanAutomaticallyUpgradeService(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ClientApplicationID(BSTR *retval) = 0;
    virtual HRESULT WINAPI put_ClientApplicationID(BSTR value) = 0;
    virtual HRESULT WINAPI get_IncludePotentiallySupersededUpdates(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_IncludePotentiallySupersededUpdates(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ServerSelection(LONG *retval) = 0;
    virtual HRESULT WINAPI put_ServerSelection(LONG value) = 0;
    virtual HRESULT WINAPI BeginSearch(BSTR criteria, IUnknown *onCompleted, VARIANT state, IUnknown **retval) = 0;
    virtual HRESULT WINAPI EndSearch(IUnknown *searchJob, ISearchResult_ **retval) = 0;
    virtual HRESULT WINAPI EscapeString(BSTR unescaped, BSTR *retval) = 0;
    virtual HRESULT WINAPI QueryHistory(LONG startIndex, LONG count, IUnknown **retval) = 0;
    virtual HRESULT WINAPI Search(BSTR criteria, ISearchResult_ **retval) = 0;
    virtual HRESULT WINAPI get_Online(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_Online(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI GetTotalHistoryCount(LONG *retval) = 0;
    virtual HRESULT WINAPI get_ServiceID(BSTR *retval) = 0;
    virtual HRESULT WINAPI put_ServiceID(BSTR value) = 0;
};

struct IDownloadResult_ : IDispatch {
    virtual HRESULT WINAPI get_HResult(LONG *retval) = 0;
    virtual HRESULT WINAPI get_ResultCode(LONG *retval) = 0;
    virtual HRESULT WINAPI GetUpdateResult(LONG updateIndex, IUnknown **retval) = 0;
};

struct IUpdateDownloader_ : IDispatch {
    virtual HRESULT WINAPI get_ClientApplicationID(BSTR *retval) = 0;
    virtual HRESULT WINAPI put_ClientApplicationID(BSTR value) = 0;
    virtual HRESULT WINAPI get_IsForced(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI put_IsForced(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_Priority(LONG *retval) = 0;
    virtual HRESULT WINAPI put_Priority(LONG value) = 0;
    virtual HRESULT WINAPI get_Updates(IUnknown **retval) = 0;
    virtual HRESULT WINAPI put_Updates(IUnknown *value) = 0;
    virtual HRESULT WINAPI BeginDownload(IUnknown *onProgressChanged, IUnknown *onCompleted,
                                         VARIANT state, IUnknown **retval) = 0;
    virtual HRESULT WINAPI Download(IDownloadResult_ **retval) = 0;
    virtual HRESULT WINAPI EndDownload(IUnknown *value, IDownloadResult_ **retval) = 0;
};

struct IUpdateSession_ : IDispatch {
    virtual HRESULT WINAPI get_ClientApplicationID(BSTR *retval) = 0;
    virtual HRESULT WINAPI put_ClientApplicationID(BSTR value) = 0;
    virtual HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI get_WebProxy(IUnknown **retval) = 0;
    virtual HRESULT WINAPI put_WebProxy(IUnknown *value) = 0;
    virtual HRESULT WINAPI CreateUpdateSearcher(IUpdateSearcher_ **retval) = 0;
    virtual HRESULT WINAPI CreateUpdateDownloader(IUpdateDownloader_ **retval) = 0;
    virtual HRESULT WINAPI CreateUpdateInstaller(IUpdateInstaller_ **retval) = 0;
};

class AutomaticUpdatesSettingsObj final : public tt::Com<AutomaticUpdatesSettingsObj, IAutomaticUpdatesSettings_> {
    LONG notif_level_ = 4; /* aunlScheduledInstallation */
    LONG sched_day_ = 0;
    LONG sched_time_ = 3;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IAutomaticUpdatesSettings_) {
            AddRef(); *out = static_cast<IAutomaticUpdatesSettings_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI get_NotificationLevel(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = __atomic_load_n(&notif_level_, __ATOMIC_ACQUIRE); return S_OK;
    }
    HRESULT WINAPI put_NotificationLevel(LONG v) override
    {
        if (v < 0 || v > 4) return E_INVALIDARG;
        __atomic_store_n(&notif_level_, v, __ATOMIC_RELEASE); return S_OK;
    }
    HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = VARIANT_FALSE; return S_OK;
    }
    HRESULT WINAPI get_Required(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = VARIANT_FALSE; return S_OK;
    }
    HRESULT WINAPI get_ScheduledInstallationDay(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = __atomic_load_n(&sched_day_, __ATOMIC_ACQUIRE); return S_OK;
    }
    HRESULT WINAPI put_ScheduledInstallationDay(LONG v) override
    {
        if (v < 0 || v > 7) return E_INVALIDARG;
        __atomic_store_n(&sched_day_, v, __ATOMIC_RELEASE); return S_OK;
    }
    HRESULT WINAPI get_ScheduledInstallationTime(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = __atomic_load_n(&sched_time_, __ATOMIC_ACQUIRE); return S_OK;
    }
    HRESULT WINAPI put_ScheduledInstallationTime(LONG v) override
    {
        if (v < 0 || v > 23) return E_INVALIDARG;
        __atomic_store_n(&sched_time_, v, __ATOMIC_RELEASE); return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI Save() override { return S_OK; }
};

class AutomaticUpdatesObj final : public tt::Com<AutomaticUpdatesObj, IAutomaticUpdates_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IAutomaticUpdates_) {
            AddRef(); *out = static_cast<IAutomaticUpdates_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IAutomaticUpdates_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = { { "ServiceEnabled", 1 }, { "Settings", 2 } };
        return dispatch_get_ids(kTbl, 2, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
        if (id == 1) {
            if (res) { tt_VariantInit(res); res->vt = VT_BOOL; res->boolVal = VARIANT_TRUE; }
            return S_OK;
        }
        if (id == 2) {
            IAutomaticUpdatesSettings_ *s = nullptr;
            HRESULT hr = get_Settings(&s);
            if (hr < 0) return hr;
            if (res) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = s; }
            else s->Release();
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI DetectNow() override { return S_OK; }
    HRESULT WINAPI Pause() override { return S_OK; }
    HRESULT WINAPI Resume() override { return S_OK; }
    HRESULT WINAPI ShowSettingsDialog() override { return S_OK; }
    HRESULT WINAPI get_Settings(IAutomaticUpdatesSettings_ **retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(IAutomaticUpdatesSettings_ *))) return E_POINTER;
        auto *o = new (std::nothrow) AutomaticUpdatesSettingsObj();
        if (!o) { *retval = nullptr; return E_OUTOFMEMORY; }
        *retval = o;
        return S_OK;
    }
    HRESULT WINAPI get_ServiceEnabled(VARIANT_BOOL *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(VARIANT_BOOL))) return E_POINTER;
        *retval = VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI EnableService() override { return S_OK; }
};

class SystemInformationObj final : public tt::Com<SystemInformationObj, ISystemInformation_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_ISystemInformation_) {
            AddRef(); *out = static_cast<ISystemInformation_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISystemInformation_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = { { "OemHardwareSupportLink", 1 }, { "RebootRequired", 2 } };
        return dispatch_get_ids(kTbl, 2, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
        if (id == 1) {
            if (res) {
                BSTR b = alloc_bstr(u"");
                if (!b) return E_OUTOFMEMORY;
                tt_VariantInit(res); res->vt = VT_BSTR; res->bstrVal = b;
            }
            return S_OK;
        }
        if (id == 2) {
            if (res) { tt_VariantInit(res); res->vt = VT_BOOL; res->boolVal = VARIANT_FALSE; }
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_OemHardwareSupportLink(BSTR *retval) override { return copy_bstr_out(u"", retval); }
    HRESULT WINAPI get_RebootRequired(VARIANT_BOOL *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(VARIANT_BOOL))) return E_POINTER;
        *retval = VARIANT_FALSE;
        return S_OK;
    }
};

class WindowsUpdateAgentInfoObj final : public tt::Com<WindowsUpdateAgentInfoObj, IWindowsUpdateAgentInfo_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWindowsUpdateAgentInfo_) {
            AddRef(); *out = static_cast<IWindowsUpdateAgentInfo_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IWindowsUpdateAgentInfo_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = { { "GetInfo", 0x60020001 } };
        return dispatch_get_ids(kTbl, 1, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (id == 0x60020001 && (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) {
            if (!p || !tt_mem_readable(p, sizeof(DISPPARAMS)) || p->cArgs != 1 ||
                !p->rgvarg || !tt_mem_readable(p->rgvarg, sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
            VARIANT out; tt_VariantInit(&out);
            HRESULT hr = GetInfo(p->rgvarg[0], &out);
            if (hr < 0) return hr;
            if (res) *res = out; else tt_VariantClear(&out);
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI GetInfo(VARIANT varInfoIdentifier, VARIANT *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(retval);
        std::u16string key;
        if (variant_to_u16(&varInfoIdentifier, &key) < 0) return E_INVALIDARG;
        if (ascii_ieq_cstr(key, "ApiMajorVersion")) {
            retval->vt = VT_I4; retval->lVal = 2; return S_OK;
        }
        if (ascii_ieq_cstr(key, "ApiMinorVersion")) {
            retval->vt = VT_I4; retval->lVal = 0; return S_OK;
        }
        if (ascii_ieq_cstr(key, "ProductVersionString")) {
            BSTR b = alloc_bstr(u"10.0." TT_WIN_BUILD_U16 u".1");
            if (!b) return E_OUTOFMEMORY;
            retval->vt = VT_BSTR; retval->bstrVal = b; return S_OK;
        }
        return E_INVALIDARG;
    }
};

struct IStringCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Item(LONG index, BSTR *retval) = 0;
    virtual HRESULT WINAPI put_Item(LONG index, BSTR value) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **retval) = 0;
    virtual HRESULT WINAPI get_Count(LONG *retval) = 0;
    virtual HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI Add(BSTR value, LONG *retval) = 0;
    virtual HRESULT WINAPI Clear() = 0;
    virtual HRESULT WINAPI Copy(IStringCollection_ **retval) = 0;
    virtual HRESULT WINAPI Insert(LONG index, BSTR value) = 0;
    virtual HRESULT WINAPI RemoveAt(LONG index) = 0;
};

class StringCollectionObj final : public tt::Com<StringCollectionObj, IStringCollection_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> items_;
public:
    ~StringCollectionObj() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IStringCollection_) {
            AddRef(); *out = static_cast<IStringCollection_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IStringCollection_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_Item(LONG index, BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        *retval = nullptr;
        std::u16string s;
        {
            tt::ScopedLock l(lock_);
            if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG;
            s = items_[(size_t)index];
        }
        BSTR b = tt_SysAllocStringLen((const WCHAR *)s.c_str(), (UINT)s.size());
        if (!b) return E_OUTOFMEMORY;
        *retval = b;
        return S_OK;
    }
    HRESULT WINAPI put_Item(LONG index, BSTR value) override
    {
        std::u16string s;
        if (value) {
            size_t len = 0;
            if (!tt_safe_cwcsnlen(value, kMaxGuestStr, &len)) return E_POINTER;
            s.assign((const char16_t *)value, len);
        }
        tt::ScopedLock l(lock_);
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG;
        items_[(size_t)index] = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        *retval = nullptr;
        std::vector<std::u16string> snap;
        { tt::ScopedLock l(lock_); snap = items_; }
        std::vector<VarBox> vars;
        vars.reserve(snap.size());
        for (const auto &s : snap) {
            VARIANT v; tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = alloc_bstr(s);
            if (!v.bstrVal) return E_OUTOFMEMORY;
            vars.push_back(adopt_var(v));
        }
        auto *en = new (std::nothrow) SimpleEnumVariantObj(std::move(vars));
        if (!en) return E_OUTOFMEMORY;
        *retval = static_cast<IUnknown *>(en);
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        LONG cnt = 0;
        {
            tt::ScopedLock l(lock_);
            cnt = (LONG)items_.size();
        }
        *retval = cnt;
        return S_OK;
    }
    HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        *retval = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI Add(BSTR value, LONG *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        std::u16string s;
        if (value) {
            size_t len = 0;
            if (!tt_safe_cwcsnlen(value, kMaxGuestStr, &len)) return E_POINTER;
            s.assign((const char16_t *)value, len);
        }
        LONG idx = 0;
        {
            tt::ScopedLock l(lock_);
            idx = (LONG)items_.size();
            items_.push_back(std::move(s));
        }
        *retval = idx;
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        tt::ScopedLock l(lock_);
        items_.clear();
        return S_OK;
    }
    HRESULT WINAPI Copy(IStringCollection_ **retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(*retval))) return E_POINTER;
        *retval = nullptr;
        auto *cp = new (std::nothrow) StringCollectionObj();
        if (!cp) return E_OUTOFMEMORY;
        {
            tt::ScopedLock l(lock_);
            cp->items_ = items_;
        }
        *retval = cp;
        return S_OK;
    }
    HRESULT WINAPI Insert(LONG index, BSTR value) override
    {
        std::u16string s;
        if (value) {
            size_t len = 0;
            if (!tt_safe_cwcsnlen(value, kMaxGuestStr, &len)) return E_POINTER;
            s.assign((const char16_t *)value, len);
        }
        tt::ScopedLock l(lock_);
        if (index < 0 || (size_t)index > items_.size()) return E_INVALIDARG;
        items_.insert(items_.begin() + index, std::move(s));
        return S_OK;
    }
    HRESULT WINAPI RemoveAt(LONG index) override
    {
        tt::ScopedLock l(lock_);
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG;
        items_.erase(items_.begin() + index);
        return S_OK;
    }
};

class InstallationResultObj final : public tt::Com<InstallationResultObj, IInstallationResult_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IInstallationResult_) {
            AddRef(); *out = static_cast<IInstallationResult_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_HResult(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; *r = 0; return S_OK; }
    HRESULT WINAPI get_RebootRequired(VARIANT_BOOL *r) override { if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER; *r = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_ResultCode(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; *r = 2; /* orcSucceeded */ return S_OK; }
    HRESULT WINAPI GetUpdateResult(LONG, IUnknown **r) override { if (r && tt_mem_writable(r, sizeof(void *))) *r = nullptr; return E_INVALIDARG; }
};

struct IWuEmptyCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Item(LONG index, IUnknown **retval) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **retval) = 0;
    virtual HRESULT WINAPI get_Count(LONG *retval) = 0;
};

class WuEmptyCollectionObj final : public tt::Com<WuEmptyCollectionObj, IWuEmptyCollection_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<IWuEmptyCollection_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_Item(LONG, IUnknown **r) override { if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER; *r = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI get__NewEnum(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *en = new (std::nothrow) SimpleEnumVariantObj();
        if (!en) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = en; return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER; *c = 0; return S_OK; }
};

struct IWuAsyncJob_ : IDispatch {
    virtual HRESULT WINAPI get_AsyncState(VARIANT *retval) = 0;
    virtual HRESULT WINAPI get_IsCompleted(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI CleanUp() = 0;
    virtual HRESULT WINAPI RequestAbort() = 0;
};

class WuAsyncJobObj final : public tt::Com<WuAsyncJobObj, IWuAsyncJob_> {
    VarBox state_;
public:
    explicit WuAsyncJobObj(VARIANT state)
    {
        VARIANT c; tt_VariantInit(&c);
        if (tt_VariantCopy(&c, &state) >= 0) state_ = adopt_var(c);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<IWuAsyncJob_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_AsyncState(VARIANT *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(r);
        return state_ ? tt_VariantCopy(r, &state_->v) : S_OK;
    }
    HRESULT WINAPI get_IsCompleted(VARIANT_BOOL *r) override { if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER; *r = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI CleanUp() override { return S_OK; }
    HRESULT WINAPI RequestAbort() override { return S_OK; }
};

class UpdateInstallerObj final : public tt::Com<UpdateInstallerObj, IUpdateInstaller_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string client_id_;
    VARIANT_BOOL forced_ = VARIANT_FALSE;
    VARIANT_BOOL allow_prompts_ = VARIANT_TRUE;
    HANDLE parent_hwnd_ = nullptr;
    ComBox<IUnknown> parent_win_;
    ComBox<IUnknown> updates_;
public:
    ~UpdateInstallerObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IUpdateInstaller_) {
            AddRef(); *out = static_cast<IUpdateInstaller_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IUpdateInstaller_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI get_ClientApplicationID(BSTR *retval) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = client_id_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, retval);
    }
    HRESULT WINAPI put_ClientApplicationID(BSTR value) override
    {
        std::u16string s;
        if (!safe_read_wstr(value, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); client_id_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_IsForced(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, forced_); return S_OK;
    }
    HRESULT WINAPI put_IsForced(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); forced_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_ParentHwnd(HANDLE *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(HANDLE))) return E_POINTER;
        *r = tt::locked_copy(mu_, parent_hwnd_); return S_OK;
    }
    HRESULT WINAPI put_ParentHwnd(HANDLE v) override
    {
        pthread_mutex_lock(&mu_); parent_hwnd_ = v; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI put_ParentWindow(IUnknown *v) override
    {
        if (v && !tt_probe_com_slots(v, {})) return E_INVALIDARG;
        if (v) { tt::AppCall app; v->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(v), old;
        if (v && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(parent_win_); parent_win_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_ParentWindow(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUnknown *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = parent_win_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *r = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI get_Updates(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUnknown *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = updates_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *r = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI put_Updates(IUnknown *v) override
    {
        if (v && !tt_probe_com_slots(v, {})) return E_INVALIDARG;
        if (v) { tt::AppCall app; v->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(v), old;
        if (v && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(updates_); updates_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI BeginInstall(IUnknown *, IUnknown *, VARIANT state, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *j = new (std::nothrow) WuAsyncJobObj(state);
        if (!j) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(j);
        return S_OK;
    }
    HRESULT WINAPI BeginUninstall(IUnknown *, IUnknown *, VARIANT state, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *j = new (std::nothrow) WuAsyncJobObj(state);
        if (!j) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(j);
        return S_OK;
    }
    HRESULT WINAPI EndInstall(IUnknown *, IInstallationResult_ **r) override { return Install(r); }
    HRESULT WINAPI EndUninstall(IUnknown *, IInstallationResult_ **r) override { return Uninstall(r); }
    HRESULT WINAPI Install(IInstallationResult_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IInstallationResult_ *))) return E_POINTER;
        auto *o = new (std::nothrow) InstallationResultObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
    HRESULT WINAPI RunWizard(BSTR, IInstallationResult_ **r) override { return Install(r); }
    HRESULT WINAPI get_IsBusy(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = VARIANT_FALSE; return S_OK;
    }
    HRESULT WINAPI Uninstall(IInstallationResult_ **r) override { return Install(r); }
    HRESULT WINAPI get_AllowSourcePrompts(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, allow_prompts_); return S_OK;
    }
    HRESULT WINAPI put_AllowSourcePrompts(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); allow_prompts_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_RebootRequiredBeforeInstallation(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = VARIANT_FALSE; return S_OK;
    }
};

class SearchResultObj final : public tt::Com<SearchResultObj, ISearchResult_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_ISearchResult_) {
            AddRef(); *out = static_cast<ISearchResult_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_ResultCode(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; *r = 2; return S_OK; }
    HRESULT WINAPI get_RootCategories(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *c = new (std::nothrow) WuEmptyCollectionObj();
        if (!c) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(c);
        return S_OK;
    }
    HRESULT WINAPI get_Updates(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *c = new (std::nothrow) WuEmptyCollectionObj();
        if (!c) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(c);
        return S_OK;
    }
    HRESULT WINAPI get_Warnings(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *c = new (std::nothrow) WuEmptyCollectionObj();
        if (!c) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(c);
        return S_OK;
    }
};

class UpdateSearcherObj final : public tt::Com<UpdateSearcherObj, IUpdateSearcher_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string client_id_;
    std::u16string service_id_;
    VARIANT_BOOL auto_upgrade_ = VARIANT_FALSE;
    VARIANT_BOOL include_superseded_ = VARIANT_FALSE;
    VARIANT_BOOL online_ = VARIANT_TRUE;
    LONG server_sel_ = 0;
public:
    ~UpdateSearcherObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IUpdateSearcher_) {
            AddRef(); *out = static_cast<IUpdateSearcher_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI get_CanAutomaticallyUpgradeService(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, auto_upgrade_); return S_OK;
    }
    HRESULT WINAPI put_CanAutomaticallyUpgradeService(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); auto_upgrade_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_ClientApplicationID(BSTR *r) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = client_id_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, r);
    }
    HRESULT WINAPI put_ClientApplicationID(BSTR v) override
    {
        std::u16string s; if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); client_id_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_IncludePotentiallySupersededUpdates(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, include_superseded_); return S_OK;
    }
    HRESULT WINAPI put_IncludePotentiallySupersededUpdates(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); include_superseded_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_ServerSelection(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = tt::locked_copy(mu_, server_sel_); return S_OK;
    }
    HRESULT WINAPI put_ServerSelection(LONG v) override
    {
        pthread_mutex_lock(&mu_); server_sel_ = v; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI BeginSearch(BSTR, IUnknown *, VARIANT state, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *j = new (std::nothrow) WuAsyncJobObj(state);
        if (!j) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(j);
        return S_OK;
    }
    HRESULT WINAPI EndSearch(IUnknown *, ISearchResult_ **r) override { return Search(nullptr, r); }
    HRESULT WINAPI EscapeString(BSTR unescaped, BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        std::u16string src;
        if (!safe_read_wstr(unescaped, &src, false)) return E_INVALIDARG;
        std::u16string out;
        out.reserve(src.size());
        for (char16_t c : src) {
            if (c == u'\'') out.push_back(u'\'');
            out.push_back(c);
        }
        return copy_bstr_out(out, retval);
    }
    HRESULT WINAPI QueryHistory(LONG startIdx, LONG count, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (startIdx < 0 || count < 0) return E_INVALIDARG;
        auto *c = new (std::nothrow) WuEmptyCollectionObj();
        if (!c) return E_OUTOFMEMORY;
        *r = static_cast<IUnknown *>(c);
        return S_OK;
    }
    HRESULT WINAPI Search(BSTR, ISearchResult_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(ISearchResult_ *))) return E_POINTER;
        auto *o = new (std::nothrow) SearchResultObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
    HRESULT WINAPI get_Online(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, online_); return S_OK;
    }
    HRESULT WINAPI put_Online(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); online_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI GetTotalHistoryCount(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = 0; return S_OK;
    }
    HRESULT WINAPI get_ServiceID(BSTR *r) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = service_id_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, r);
    }
    HRESULT WINAPI put_ServiceID(BSTR v) override
    {
        std::u16string s; if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); service_id_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK;
    }
};

class DownloadResultObj final : public tt::Com<DownloadResultObj, IDownloadResult_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDownloadResult_) {
            AddRef(); *out = static_cast<IDownloadResult_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_HResult(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; *r = 0; return S_OK; }
    HRESULT WINAPI get_ResultCode(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; *r = 2; return S_OK; }
    HRESULT WINAPI GetUpdateResult(LONG, IUnknown **r) override { if (r && tt_mem_writable(r, sizeof(void *))) *r = nullptr; return E_INVALIDARG; }
};

class UpdateDownloaderObj final : public tt::Com<UpdateDownloaderObj, IUpdateDownloader_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string client_id_;
    VARIANT_BOOL forced_ = VARIANT_FALSE;
    LONG priority_ = 2;
    ComBox<IUnknown> updates_;
public:
    ~UpdateDownloaderObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IUpdateDownloader_) {
            AddRef(); *out = static_cast<IUpdateDownloader_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI get_ClientApplicationID(BSTR *r) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = client_id_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, r);
    }
    HRESULT WINAPI put_ClientApplicationID(BSTR v) override
    {
        std::u16string s; if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); client_id_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_IsForced(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = tt::locked_copy(mu_, forced_); return S_OK;
    }
    HRESULT WINAPI put_IsForced(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); forced_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_Priority(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        *r = tt::locked_copy(mu_, priority_); return S_OK;
    }
    HRESULT WINAPI put_Priority(LONG v) override
    {
        pthread_mutex_lock(&mu_); priority_ = v; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_Updates(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUnknown *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = updates_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *r = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI put_Updates(IUnknown *v) override
    {
        if (v && !tt_probe_com_slots(v, {})) return E_INVALIDARG;
        if (v) { tt::AppCall app; v->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(v), old;
        if (v && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(updates_); updates_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI BeginDownload(IUnknown *, IUnknown *, VARIANT state, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        auto *j = new (std::nothrow) WuAsyncJobObj(state);
        if (!j) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = static_cast<IUnknown *>(j);
        return S_OK;
    }
    HRESULT WINAPI Download(IDownloadResult_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IDownloadResult_ *))) return E_POINTER;
        auto *o = new (std::nothrow) DownloadResultObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
    HRESULT WINAPI EndDownload(IUnknown *, IDownloadResult_ **r) override { return Download(r); }
};

class UpdateSessionObj final : public tt::Com<UpdateSessionObj, IUpdateSession_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string client_id_;
    ComBox<IUnknown> proxy_;
public:
    ~UpdateSessionObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IUpdateSession_) {
            AddRef(); *out = static_cast<IUpdateSession_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IUpdateSession_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = {
            { "ClientApplicationID", 1 }, { "ReadOnly", 2 },
            { "CreateUpdateSearcher", 3 }, { "CreateUpdateDownloader", 4 }, { "CreateUpdateInstaller", 5 },
        };
        return dispatch_get_ids(kTbl, 5, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (id == 1 && (flags & DISPATCH_PROPERTYGET_)) {
            BSTR b = nullptr; HRESULT hr = get_ClientApplicationID(&b);
            if (hr < 0) return hr;
            if (res) { tt_VariantInit(res); res->vt = VT_BSTR; res->bstrVal = b; } else tt_SysFreeString(b);
            return S_OK;
        }
        if (id == 2 && (flags & DISPATCH_PROPERTYGET_)) {
            if (res) { tt_VariantInit(res); res->vt = VT_BOOL; res->boolVal = VARIANT_FALSE; }
            return S_OK;
        }
        if (id == 3 && (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) {
            IUpdateSearcher_ *o = nullptr; HRESULT hr = CreateUpdateSearcher(&o);
            if (hr < 0) return hr;
            if (res) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = o; } else o->Release();
            return S_OK;
        }
        if (id == 4 && (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) {
            IUpdateDownloader_ *o = nullptr; HRESULT hr = CreateUpdateDownloader(&o);
            if (hr < 0) return hr;
            if (res) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = o; } else o->Release();
            return S_OK;
        }
        if (id == 5 && (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) {
            IUpdateInstaller_ *o = nullptr; HRESULT hr = CreateUpdateInstaller(&o);
            if (hr < 0) return hr;
            if (res) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = o; } else o->Release();
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI get_ClientApplicationID(BSTR *r) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = client_id_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, r);
    }
    HRESULT WINAPI put_ClientApplicationID(BSTR v) override
    {
        std::u16string s; if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); client_id_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_ReadOnly(VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        *r = VARIANT_FALSE; return S_OK;
    }
    HRESULT WINAPI get_WebProxy(IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUnknown *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = proxy_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *r = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI put_WebProxy(IUnknown *v) override
    {
        if (v && !tt_probe_com_slots(v, {})) return E_INVALIDARG;
        if (v) { tt::AppCall app; v->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(v), old;
        if (v && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(proxy_); proxy_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI CreateUpdateSearcher(IUpdateSearcher_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUpdateSearcher_ *))) return E_POINTER;
        auto *o = new (std::nothrow) UpdateSearcherObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
    HRESULT WINAPI CreateUpdateDownloader(IUpdateDownloader_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUpdateDownloader_ *))) return E_POINTER;
        auto *o = new (std::nothrow) UpdateDownloaderObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
    HRESULT WINAPI CreateUpdateInstaller(IUpdateInstaller_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(IUpdateInstaller_ *))) return E_POINTER;
        auto *o = new (std::nothrow) UpdateInstallerObj();
        if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
        *r = o;
        return S_OK;
    }
};

/* ================================================================== 4. msado15 (6 classes) */

typedef LONG_PTR ADO_LONGPTR_;

struct _ADO_ : IDispatch {
    virtual HRESULT WINAPI get_Properties(IUnknown **object) = 0;
};

struct _Recordset_;
struct _Connection_;
struct _Parameter_;

struct Connection15_ : _ADO_ {
    virtual HRESULT WINAPI get_ConnectionString(BSTR *str) = 0;
    virtual HRESULT WINAPI put_ConnectionString(BSTR str) = 0;
    virtual HRESULT WINAPI get_CommandTimeout(LONG *timeout) = 0;
    virtual HRESULT WINAPI put_CommandTimeout(LONG timeout) = 0;
    virtual HRESULT WINAPI get_ConnectionTimeout(LONG *timeout) = 0;
    virtual HRESULT WINAPI put_ConnectionTimeout(LONG timeout) = 0;
    virtual HRESULT WINAPI get_Version(BSTR *str) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI Execute(BSTR command, VARIANT *records_affected, LONG options, _Recordset_ **record_set) = 0;
    virtual HRESULT WINAPI BeginTrans(LONG *transaction_level) = 0;
    virtual HRESULT WINAPI CommitTrans() = 0;
    virtual HRESULT WINAPI RollbackTrans() = 0;
    virtual HRESULT WINAPI Open(BSTR connection_str, BSTR user_id, BSTR password, LONG options) = 0;
    virtual HRESULT WINAPI get_Errors(IUnknown **object) = 0;
    virtual HRESULT WINAPI get_DefaultDatabase(BSTR *str) = 0;
    virtual HRESULT WINAPI put_DefaultDatabase(BSTR str) = 0;
    virtual HRESULT WINAPI get_IsolationLevel(LONG *level) = 0;
    virtual HRESULT WINAPI put_IsolationLevel(LONG level) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *attr) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG attr) = 0;
    virtual HRESULT WINAPI get_CursorLocation(LONG *cursor_loc) = 0;
    virtual HRESULT WINAPI put_CursorLocation(LONG cursor_loc) = 0;
    virtual HRESULT WINAPI get_Mode(LONG *mode) = 0;
    virtual HRESULT WINAPI put_Mode(LONG mode) = 0;
    virtual HRESULT WINAPI get_Provider(BSTR *str) = 0;
    virtual HRESULT WINAPI put_Provider(BSTR str) = 0;
    virtual HRESULT WINAPI get_State(LONG *state) = 0;
    virtual HRESULT WINAPI OpenSchema(LONG schema, VARIANT restrictions, VARIANT schema_id, _Recordset_ **record_set) = 0;
};

struct _Connection_ : Connection15_ {
    virtual HRESULT WINAPI Cancel() = 0;
};

struct _Parameter_ : _ADO_ {
    virtual HRESULT WINAPI get_Name(BSTR *str) = 0;
    virtual HRESULT WINAPI put_Name(BSTR str) = 0;
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT val) = 0;
    virtual HRESULT WINAPI get_Type(LONG *data_type) = 0;
    virtual HRESULT WINAPI put_Type(LONG data_type) = 0;
    virtual HRESULT WINAPI put_Direction(LONG direction) = 0;
    virtual HRESULT WINAPI get_Direction(LONG *direction) = 0;
    virtual HRESULT WINAPI put_Precision(BYTE precision) = 0;
    virtual HRESULT WINAPI get_Precision(BYTE *precision) = 0;
    virtual HRESULT WINAPI put_NumericScale(BYTE scale) = 0;
    virtual HRESULT WINAPI get_NumericScale(BYTE *scale) = 0;
    virtual HRESULT WINAPI put_Size(ADO_LONGPTR_ size) = 0;
    virtual HRESULT WINAPI get_Size(ADO_LONGPTR_ *size) = 0;
    virtual HRESULT WINAPI AppendChunk(VARIANT val) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *attrs) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG attrs) = 0;
};

struct Command15_ : _ADO_ {
    virtual HRESULT WINAPI get_ActiveConnection(_Connection_ **object) = 0;
    virtual HRESULT WINAPI putref_ActiveConnection(_Connection_ *object) = 0;
    virtual HRESULT WINAPI put_ActiveConnection(VARIANT object) = 0;
    virtual HRESULT WINAPI get_CommandText(BSTR *str) = 0;
    virtual HRESULT WINAPI put_CommandText(BSTR str) = 0;
    virtual HRESULT WINAPI get_CommandTimeout(LONG *timeout) = 0;
    virtual HRESULT WINAPI put_CommandTimeout(LONG timeout) = 0;
    virtual HRESULT WINAPI get_Prepared(VARIANT_BOOL *prepared) = 0;
    virtual HRESULT WINAPI put_Prepared(VARIANT_BOOL prepared) = 0;
    virtual HRESULT WINAPI Execute(VARIANT *records_affected, VARIANT *parameters, LONG options, _Recordset_ **record_set) = 0;
    virtual HRESULT WINAPI CreateParameter(BSTR name, LONG type, LONG direction, ADO_LONGPTR_ size,
                                           VARIANT value, _Parameter_ **parameter) = 0;
    virtual HRESULT WINAPI get_Parameters(IUnknown **object) = 0;
    virtual HRESULT WINAPI put_CommandType(LONG cmd_type) = 0;
    virtual HRESULT WINAPI get_CommandType(LONG *cmd_type) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
};

struct Command25_ : Command15_ {
    virtual HRESULT WINAPI get_State(LONG *state) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};

struct _Command_ : Command25_ {
    virtual HRESULT WINAPI putref_CommandStream(IUnknown *stream) = 0;
    virtual HRESULT WINAPI get_CommandStream(VARIANT *stream) = 0;
    virtual HRESULT WINAPI put_Dialect(BSTR dialect) = 0;
    virtual HRESULT WINAPI get_Dialect(BSTR *dialect) = 0;
    virtual HRESULT WINAPI put_NamedParameters(VARIANT_BOOL named_parameters) = 0;
    virtual HRESULT WINAPI get_NamedParameters(VARIANT_BOOL *named_parameters) = 0;
};

struct _Record_ : _ADO_ {
    virtual HRESULT WINAPI get_ActiveConnection(VARIANT *connection) = 0;
    virtual HRESULT WINAPI put_ActiveConnection(BSTR connection) = 0;
    virtual HRESULT WINAPI putref_ActiveConnection(_Connection_ *connection) = 0;
    virtual HRESULT WINAPI get_State(LONG *state) = 0;
    virtual HRESULT WINAPI get_Source(VARIANT *source) = 0;
    virtual HRESULT WINAPI put_Source(BSTR source) = 0;
    virtual HRESULT WINAPI putref_Source(IDispatch *source) = 0;
    virtual HRESULT WINAPI get_Mode(LONG *mode) = 0;
    virtual HRESULT WINAPI put_Mode(LONG mode) = 0;
    virtual HRESULT WINAPI get_ParentURL(BSTR *parent_URL) = 0;
    virtual HRESULT WINAPI MoveRecord(BSTR source, BSTR dest, BSTR user, BSTR pass, LONG options,
                                      VARIANT_BOOL async, BSTR *new_URL) = 0;
    virtual HRESULT WINAPI CopyRecord(BSTR source, BSTR dest, BSTR user, BSTR pass, LONG options,
                                      VARIANT_BOOL async, BSTR *new_URL) = 0;
    virtual HRESULT WINAPI DeleteRecord(BSTR source, VARIANT_BOOL async) = 0;
    virtual HRESULT WINAPI Open(VARIANT source, VARIANT active_conn, LONG mode, LONG create_opts,
                                LONG open_opts, BSTR user, BSTR pass) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI get_Fields(IUnknown **fields) = 0;
    virtual HRESULT WINAPI get_RecordType(LONG *type) = 0;
    virtual HRESULT WINAPI GetChildren(_Recordset_ **record_set) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};

struct Recordset15_ : _ADO_ {
    virtual HRESULT WINAPI get_AbsolutePosition(ADO_LONGPTR_ *position) = 0;
    virtual HRESULT WINAPI put_AbsolutePosition(ADO_LONGPTR_ position) = 0;
    virtual HRESULT WINAPI putref_ActiveConnection(IDispatch *connection) = 0;
    virtual HRESULT WINAPI put_ActiveConnection(VARIANT connection) = 0;
    virtual HRESULT WINAPI get_ActiveConnection(VARIANT *connection) = 0;
    virtual HRESULT WINAPI get_BOF(VARIANT_BOOL *bof) = 0;
    virtual HRESULT WINAPI get_Bookmark(VARIANT *bookmark) = 0;
    virtual HRESULT WINAPI put_Bookmark(VARIANT bookmark) = 0;
    virtual HRESULT WINAPI get_CacheSize(LONG *size) = 0;
    virtual HRESULT WINAPI put_CacheSize(LONG size) = 0;
    virtual HRESULT WINAPI get_CursorType(LONG *cursor_type) = 0;
    virtual HRESULT WINAPI put_CursorType(LONG cursor_type) = 0;
    virtual HRESULT WINAPI get_EOF(VARIANT_BOOL *eof) = 0;
    virtual HRESULT WINAPI get_Fields(IUnknown **object) = 0;
    virtual HRESULT WINAPI get_LockType(LONG *lock_type) = 0;
    virtual HRESULT WINAPI put_LockType(LONG lock_type) = 0;
    virtual HRESULT WINAPI get_MaxRecords(ADO_LONGPTR_ *max_records) = 0;
    virtual HRESULT WINAPI put_MaxRecords(ADO_LONGPTR_ max_records) = 0;
    virtual HRESULT WINAPI get_RecordCount(ADO_LONGPTR_ *count) = 0;
    virtual HRESULT WINAPI putref_Source(IDispatch *source) = 0;
    virtual HRESULT WINAPI put_Source(BSTR source) = 0;
    virtual HRESULT WINAPI get_Source(VARIANT *source) = 0;
    virtual HRESULT WINAPI AddNew(VARIANT field_list, VARIANT values) = 0;
    virtual HRESULT WINAPI CancelUpdate() = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI Delete(LONG affect_records) = 0;
    virtual HRESULT WINAPI GetRows(LONG rows, VARIANT start, VARIANT fields, VARIANT *var) = 0;
    virtual HRESULT WINAPI Move(ADO_LONGPTR_ num_records, VARIANT start) = 0;
    virtual HRESULT WINAPI MoveNext() = 0;
    virtual HRESULT WINAPI MovePrevious() = 0;
    virtual HRESULT WINAPI MoveFirst() = 0;
    virtual HRESULT WINAPI MoveLast() = 0;
    virtual HRESULT WINAPI Open(VARIANT source, VARIANT active_connection, LONG cursor_type,
                                LONG lock_type, LONG options) = 0;
    virtual HRESULT WINAPI Requery(LONG options) = 0;
    virtual HRESULT WINAPI _xResync(LONG affect_records) = 0;
    virtual HRESULT WINAPI Update(VARIANT fields, VARIANT values) = 0;
    virtual HRESULT WINAPI get_AbsolutePage(ADO_LONGPTR_ *position) = 0;
    virtual HRESULT WINAPI put_AbsolutePage(ADO_LONGPTR_ position) = 0;
    virtual HRESULT WINAPI get_EditMode(LONG *mode) = 0;
    virtual HRESULT WINAPI get_Filter(VARIANT *criteria) = 0;
    virtual HRESULT WINAPI put_Filter(VARIANT criteria) = 0;
    virtual HRESULT WINAPI get_PageCount(ADO_LONGPTR_ *count) = 0;
    virtual HRESULT WINAPI get_PageSize(LONG *size) = 0;
    virtual HRESULT WINAPI put_PageSize(LONG size) = 0;
    virtual HRESULT WINAPI get_Sort(BSTR *criteria) = 0;
    virtual HRESULT WINAPI put_Sort(BSTR criteria) = 0;
    virtual HRESULT WINAPI get_Status(LONG *status) = 0;
    virtual HRESULT WINAPI get_State(LONG *state) = 0;
    virtual HRESULT WINAPI _xClone(_Recordset_ **object) = 0;
    virtual HRESULT WINAPI UpdateBatch(LONG affect_records) = 0;
    virtual HRESULT WINAPI CancelBatch(LONG affect_records) = 0;
    virtual HRESULT WINAPI get_CursorLocation(LONG *cursor_loc) = 0;
    virtual HRESULT WINAPI put_CursorLocation(LONG cursor_loc) = 0;
    virtual HRESULT WINAPI NextRecordset(VARIANT *records_affected, _Recordset_ **record_set) = 0;
    virtual HRESULT WINAPI Supports(LONG cursor_options, VARIANT_BOOL *ret) = 0;
    virtual HRESULT WINAPI get_Collect(VARIANT index, VARIANT *var) = 0;
    virtual HRESULT WINAPI put_Collect(VARIANT index, VARIANT var) = 0;
    virtual HRESULT WINAPI get_MarshalOptions(LONG *options) = 0;
    virtual HRESULT WINAPI put_MarshalOptions(LONG options) = 0;
    virtual HRESULT WINAPI Find(BSTR criteria, LONG skip_records, LONG search_direction, VARIANT start) = 0;
};

struct Recordset20_ : Recordset15_ {
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI get_DataSource(IUnknown **data_source) = 0;
    virtual HRESULT WINAPI putref_DataSource(IUnknown *data_source) = 0;
    virtual HRESULT WINAPI _xSave(BSTR filename, LONG persist_format) = 0;
    virtual HRESULT WINAPI get_ActiveCommand(IDispatch **cmd) = 0;
    virtual HRESULT WINAPI put_StayInSync(VARIANT_BOOL stay_in_sync) = 0;
    virtual HRESULT WINAPI get_StayInSync(VARIANT_BOOL *stay_in_sync) = 0;
    virtual HRESULT WINAPI GetString(LONG string_format, LONG num_rows, BSTR col_delim,
                                     BSTR row_delim, BSTR null_expr, BSTR *ret_string) = 0;
    virtual HRESULT WINAPI get_DataMember(BSTR *data_member) = 0;
    virtual HRESULT WINAPI put_DataMember(BSTR data_member) = 0;
    virtual HRESULT WINAPI CompareBookmarks(VARIANT bookmark1, VARIANT bookmark2, LONG *compare) = 0;
    virtual HRESULT WINAPI Clone(LONG lock_type, _Recordset_ **object) = 0;
    virtual HRESULT WINAPI Resync(LONG affect_records, LONG resync_values) = 0;
};

struct Recordset21_ : Recordset20_ {
    virtual HRESULT WINAPI Seek(VARIANT key_values, LONG seek_option) = 0;
    virtual HRESULT WINAPI put_Index(BSTR index) = 0;
    virtual HRESULT WINAPI get_Index(BSTR *index) = 0;
};

struct _Recordset_ : Recordset21_ {
    virtual HRESULT WINAPI Save(VARIANT destination, LONG persist_format) = 0;
};

struct _Stream_ : IDispatch {
    virtual HRESULT WINAPI get_Size(ADO_LONGPTR_ *size) = 0;
    virtual HRESULT WINAPI get_EOS(VARIANT_BOOL *eos) = 0;
    virtual HRESULT WINAPI get_Position(ADO_LONGPTR_ *position) = 0;
    virtual HRESULT WINAPI put_Position(ADO_LONGPTR_ position) = 0;
    virtual HRESULT WINAPI get_Type(LONG *type) = 0;
    virtual HRESULT WINAPI put_Type(LONG type) = 0;
    virtual HRESULT WINAPI get_LineSeparator(LONG *separator) = 0;
    virtual HRESULT WINAPI put_LineSeparator(LONG separator) = 0;
    virtual HRESULT WINAPI get_State(LONG *state) = 0;
    virtual HRESULT WINAPI get_Mode(LONG *mode) = 0;
    virtual HRESULT WINAPI put_Mode(LONG mode) = 0;
    virtual HRESULT WINAPI get_Charset(BSTR *charset) = 0;
    virtual HRESULT WINAPI put_Charset(BSTR charset) = 0;
    virtual HRESULT WINAPI Read(LONG num_bytes, VARIANT *val) = 0;
    virtual HRESULT WINAPI Open(VARIANT source, LONG mode, LONG options, BSTR username, BSTR password) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI SkipLine() = 0;
    virtual HRESULT WINAPI Write(VARIANT buffer) = 0;
    virtual HRESULT WINAPI SetEOS() = 0;
    virtual HRESULT WINAPI CopyTo(_Stream_ *dest, ADO_LONGPTR_ size) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI SaveToFile(BSTR FileName, LONG options) = 0;
    virtual HRESULT WINAPI LoadFromFile(BSTR filename) = 0;
    virtual HRESULT WINAPI ReadText(LONG size, BSTR *str) = 0;
    virtual HRESULT WINAPI WriteText(BSTR data, LONG options) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};

} // namespace tt_p4_com
template <> inline constexpr const GUID *tt::disp_iid<tt_p4_com::_Stream_> = &tt_p4_com::IID__Stream_;
template <> inline constexpr const GUID *tt::disp_iid<tt_p4_com::_Connection_> = &tt_p4_com::IID__Connection_;
template <> inline constexpr const GUID *tt::disp_iid<tt_p4_com::_Recordset_> = &tt_p4_com::IID__Recordset_;
template <> inline constexpr const GUID *tt::disp_iid<tt_p4_com::_Parameter_> = &tt_p4_com::IID__Parameter_;
namespace tt_p4_com {
static constexpr tt::DispMember kStream[] = {
    TT_DISP_GET(_Stream_, Size, 1), TT_DISP_GET(_Stream_, EOS, 2), TT_DISP_PROP(_Stream_, Position, 3),
    TT_DISP_PROP(_Stream_, Type, 4), TT_DISP_PROP(_Stream_, LineSeparator, 5), TT_DISP_GET(_Stream_, State, 6),
    TT_DISP_PROP(_Stream_, Mode, 7), TT_DISP_PROP(_Stream_, Charset, 8), TT_DISP_METHOD(_Stream_, Read, " NumBytes=-1", 9),
    TT_DISP_METHOD(_Stream_, Open, " Source? Mode=0 Options=-1 UserName= Password=", 10),
    TT_DISP_METHOD(_Stream_, Close, "", 11), TT_DISP_METHOD(_Stream_, SkipLine, "", 12),
    TT_DISP_METHOD(_Stream_, Write, " Buffer", 13), TT_DISP_METHOD(_Stream_, SetEOS, "", 14),
    TT_DISP_METHOD(_Stream_, CopyTo, " DestStream CharNumber=-1", 15), TT_DISP_METHOD(_Stream_, Flush, "", 16),
    TT_DISP_METHOD(_Stream_, SaveToFile, " FileName Options=1", 17), TT_DISP_METHOD(_Stream_, LoadFromFile, " FileName", 18),
    TT_DISP_METHOD(_Stream_, ReadText, " NumChars=-1", 19), TT_DISP_METHOD(_Stream_, WriteText, " Data Options=0", 20),
    TT_DISP_METHOD(_Stream_, Cancel, "", 21),
};
static constexpr tt::DispTable kStreamTable = { kStream, std::size(kStream) };

static constexpr tt::DispMember kADOConnection[] = {
    TT_DISP_GET(_Connection_, Properties, 500),
    TT_DISP_PROP(_Connection_, ConnectionString, 0),
    TT_DISP_PROP(_Connection_, CommandTimeout, 2),
    TT_DISP_PROP(_Connection_, ConnectionTimeout, 3),
    TT_DISP_GET(_Connection_, Version, 4),
    TT_DISP_METHOD(_Connection_, Close, "", 5),
    TT_DISP_METHOD(_Connection_, Execute, " CommandText RecordsAffected? Options=-1", 6),
    TT_DISP_METHOD(_Connection_, BeginTrans, "", 7),
    TT_DISP_METHOD(_Connection_, CommitTrans, "", 8),
    TT_DISP_METHOD(_Connection_, RollbackTrans, "", 9),
    TT_DISP_METHOD(_Connection_, Open, " ConnectionString= UserID= Password= Options=-1", 10),
    TT_DISP_GET(_Connection_, Errors, 11),
    TT_DISP_PROP(_Connection_, DefaultDatabase, 12),
    TT_DISP_PROP(_Connection_, IsolationLevel, 13),
    TT_DISP_PROP(_Connection_, Attributes, 14),
    TT_DISP_PROP(_Connection_, CursorLocation, 15),
    TT_DISP_PROP(_Connection_, Mode, 16),
    TT_DISP_PROP(_Connection_, Provider, 17),
    TT_DISP_GET(_Connection_, State, 18),
    TT_DISP_METHOD(_Connection_, OpenSchema, " Schema Restrictions? SchemaID?", 19),
    TT_DISP_METHOD(_Connection_, Cancel, "", 21),
};
static constexpr tt::DispTable kADOConnectionTable = { kADOConnection, std::size(kADOConnection) };

static constexpr tt::DispMember kADOParameter[] = {
    TT_DISP_GET(_Parameter_, Properties, 500),
    TT_DISP_PROP(_Parameter_, Name, 1),
    TT_DISP_PROP(_Parameter_, Value, 0),
    TT_DISP_PROP(_Parameter_, Type, 2),
    TT_DISP_PROP(_Parameter_, Direction, 3),
    TT_DISP_PROP(_Parameter_, Precision, 4),
    TT_DISP_PROP(_Parameter_, NumericScale, 5),
    TT_DISP_PROP(_Parameter_, Size, 6),
    TT_DISP_METHOD(_Parameter_, AppendChunk, " Val", 7),
    TT_DISP_PROP(_Parameter_, Attributes, 8),
};
static constexpr tt::DispTable kADOParameterTable = { kADOParameter, std::size(kADOParameter) };

static constexpr tt::DispMember kADOCommand[] = {
    TT_DISP_GET(_Command_, Properties, 500),
    TT_DISP_GET(_Command_, ActiveConnection, 1),
    tt::disp_put<&_Command_::put_ActiveConnection>("ActiveConnection", 1),
    tt::disp_putref<&_Command_::putref_ActiveConnection>("ActiveConnection", 1),
    TT_DISP_PROP(_Command_, CommandText, 2),
    TT_DISP_PROP(_Command_, CommandTimeout, 3),
    TT_DISP_PROP(_Command_, Prepared, 4),
    TT_DISP_METHOD(_Command_, Execute, " RecordsAffected? Parameters? Options=-1", 5),
    TT_DISP_METHOD(_Command_, CreateParameter, " Name= Type=0 Direction=1 Size=0 Value?", 6),
    TT_DISP_GET(_Command_, Parameters, 0),
    TT_DISP_PROP(_Command_, CommandType, 7),
    TT_DISP_PROP(_Command_, Name, 8),
    TT_DISP_GET(_Command_, State, 9),
    TT_DISP_METHOD(_Command_, Cancel, "", 10),
    TT_DISP_GET(_Command_, CommandStream, 11),
    tt::disp_putref<&_Command_::putref_CommandStream>("CommandStream", 11),
    TT_DISP_PROP(_Command_, Dialect, 12),
    TT_DISP_PROP(_Command_, NamedParameters, 13),
};
static constexpr tt::DispTable kADOCommandTable = { kADOCommand, std::size(kADOCommand) };

static constexpr tt::DispMember kADORecord[] = {
    TT_DISP_GET(_Record_, Properties, 500),
    TT_DISP_GET(_Record_, ActiveConnection, 1),
    tt::disp_put<&_Record_::put_ActiveConnection>("ActiveConnection", 1),
    tt::disp_putref<&_Record_::putref_ActiveConnection>("ActiveConnection", 1),
    TT_DISP_GET(_Record_, State, 2),
    TT_DISP_GET(_Record_, Source, 3),
    tt::disp_put<&_Record_::put_Source>("Source", 3),
    tt::disp_putref<&_Record_::putref_Source>("Source", 3),
    TT_DISP_PROP(_Record_, Mode, 4),
    TT_DISP_GET(_Record_, ParentURL, 5),
    TT_DISP_METHOD(_Record_, MoveRecord, " Source= Destination= UserName= Password= Options=-1 Async=0", 6),
    TT_DISP_METHOD(_Record_, CopyRecord, " Source= Destination= UserName= Password= Options=-1 Async=0", 7),
    TT_DISP_METHOD(_Record_, DeleteRecord, " Source= Async=0", 8),
    TT_DISP_METHOD(_Record_, Open, " Source? ActiveConnection? Mode=0 CreateOptions=-1 Options=-1 UserName= Password=", 9),
    TT_DISP_METHOD(_Record_, Close, "", 10),
    TT_DISP_GET(_Record_, Fields, 0),
    TT_DISP_GET(_Record_, RecordType, 11),
    TT_DISP_METHOD(_Record_, GetChildren, "", 12),
    TT_DISP_METHOD(_Record_, Cancel, "", 13),
};
static constexpr tt::DispTable kADORecordTable = { kADORecord, std::size(kADORecord) };

static constexpr tt::DispMember kADORecordset[] = {
    TT_DISP_GET(_Recordset_, Properties, 500),
    TT_DISP_PROP(_Recordset_, AbsolutePosition, 1000),
    TT_DISP_GET(_Recordset_, ActiveConnection, 1001),
    tt::disp_put<&_Recordset_::put_ActiveConnection>("ActiveConnection", 1001),
    tt::disp_putref<&_Recordset_::putref_ActiveConnection>("ActiveConnection", 1001),
    TT_DISP_GET(_Recordset_, BOF, 0x3EA),
    TT_DISP_PROP(_Recordset_, Bookmark, 1003),
    TT_DISP_PROP(_Recordset_, CacheSize, 1004),
    TT_DISP_PROP(_Recordset_, CursorType, 1005),
    TT_DISP_GET(_Recordset_, EOF, 0x3EE),
    TT_DISP_GET(_Recordset_, Fields, 0),
    TT_DISP_PROP(_Recordset_, LockType, 1008),
    TT_DISP_PROP(_Recordset_, MaxRecords, 1009),
    TT_DISP_GET(_Recordset_, RecordCount, 0x3F2),
    TT_DISP_GET(_Recordset_, Source, 1011),
    tt::disp_put<&_Recordset_::put_Source>("Source", 1011),
    tt::disp_putref<&_Recordset_::putref_Source>("Source", 1011),
    TT_DISP_METHOD(_Recordset_, AddNew, " FieldList? Values?", 1012),
    TT_DISP_METHOD(_Recordset_, CancelUpdate, "", 1013),
    TT_DISP_METHOD(_Recordset_, Close, "", 0x3F6),
    TT_DISP_METHOD(_Recordset_, Delete, " AffectRecords=1", 1015),
    TT_DISP_METHOD(_Recordset_, GetRows, " Rows=-1 Start? Fields?", 1016),
    TT_DISP_METHOD(_Recordset_, Move, " NumRecords Start?", 1017),
    TT_DISP_METHOD(_Recordset_, MoveNext, "", 1018),
    TT_DISP_METHOD(_Recordset_, MovePrevious, "", 1019),
    TT_DISP_METHOD(_Recordset_, MoveFirst, "", 1020),
    TT_DISP_METHOD(_Recordset_, MoveLast, "", 1021),
    TT_DISP_METHOD(_Recordset_, Open, " Source? ActiveConnection? CursorType=-1 LockType=-1 Options=-1", 1022),
    TT_DISP_METHOD(_Recordset_, Requery, " Options=-1", 1023),
    TT_DISP_METHOD(_Recordset_, Update, " Fields? Values?", 1025),
    TT_DISP_PROP(_Recordset_, AbsolutePage, 1047),
    TT_DISP_GET(_Recordset_, EditMode, 1026),
    TT_DISP_PROP(_Recordset_, Filter, 1030),
    TT_DISP_GET(_Recordset_, PageCount, 1050),
    TT_DISP_PROP(_Recordset_, PageSize, 1048),
    TT_DISP_PROP(_Recordset_, Sort, 1031),
    TT_DISP_GET(_Recordset_, Status, 1029),
    TT_DISP_GET(_Recordset_, State, 0x41E),
    TT_DISP_METHOD(_Recordset_, UpdateBatch, " AffectRecords=3", 1035),
    TT_DISP_METHOD(_Recordset_, CancelBatch, " AffectRecords=3", 1049),
    TT_DISP_PROP(_Recordset_, CursorLocation, 1051),
    TT_DISP_METHOD(_Recordset_, NextRecordset, " RecordsAffected?", 1052),
    TT_DISP_METHOD(_Recordset_, Supports, " CursorOptions", 1036),
    TT_DISP_PROP_OF(_Recordset_, Collect, " Index", -8),
    TT_DISP_PROP(_Recordset_, MarshalOptions, 1053),
    TT_DISP_METHOD(_Recordset_, Find, " Criteria SkipRecords=0 SearchDirection=1 Start?", 1058),
    TT_DISP_METHOD(_Recordset_, Cancel, "", 1055),
    TT_DISP_GET(_Recordset_, DataSource, 1056),
    tt::disp_putref<&_Recordset_::putref_DataSource>("DataSource", 1056),
    TT_DISP_GET(_Recordset_, ActiveCommand, 1061),
    TT_DISP_PROP(_Recordset_, StayInSync, 1063),
    TT_DISP_METHOD(_Recordset_, GetString, " StringFormat=2 NumRows=-1 ColumnDelimeter= RowDelimeter= NullExpr=", 1062),
    TT_DISP_PROP(_Recordset_, DataMember, 1064),
    TT_DISP_METHOD(_Recordset_, CompareBookmarks, " Bookmark1 Bookmark2", 1065),
    TT_DISP_METHOD(_Recordset_, Clone, " LockType=-1", 1034),
    TT_DISP_METHOD(_Recordset_, Resync, " AffectRecords=3 ResyncValues=2", 1024),
    TT_DISP_METHOD(_Recordset_, Seek, " KeyValues SeekOption=1", 1066),
    TT_DISP_PROP(_Recordset_, Index, 1067),
    TT_DISP_METHOD(_Recordset_, Save, " Destination? PersistFormat=0", 1057),
};
static constexpr tt::DispTable kADORecordsetTable = { kADORecordset, std::size(kADORecordset) };

/* ---- Shared COM Error / ConnectionPoint / OLE DB Rowset / ADO Collection helpers ---- */

static constexpr HRESULT CONNECT_E_NOCONNECTION_  = (HRESULT)0x80040200;
static constexpr HRESULT CONNECT_E_CANNOTCONNECT_ = (HRESULT)0x80040202;
static constexpr HRESULT DB_E_BADACCESSORHANDLE_  = (HRESULT)0x80040E00;
static constexpr HRESULT DB_E_ERRORSOCCURRED_     = (HRESULT)0x80040E21;
static constexpr HRESULT DB_S_ERRORSOCCURRED_     = (HRESULT)0x00040EDA;
static constexpr HRESULT DB_S_ENDOFROWSET_        = (HRESULT)0x00040EC6;
static constexpr HRESULT AD_ERR_ITEMNOTFOUND_     = (HRESULT)0x800A0CC1;
static constexpr HRESULT AD_ERR_FEATURENOTAVAIL_  = (HRESULT)0x800A0CB3;
static constexpr HRESULT AD_ERR_OBJECTNOTSET_     = (HRESULT)0x800A0D5C;
static constexpr HRESULT DB_E_BADSTARTPOSITION_   = (HRESULT)0x80040E1E;

TT_GUID(IID_ISupportErrorInfo_,          0xdf0b3d60, 0x548f, 0x101b, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19);
TT_GUID(IID_IConnectionPointContainer_,  0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IEnumConnectionPoints_,      0xb196b285, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IConnectionPoint_,           0xb196b286, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IEnumConnections_,           0xb196b287, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(DIID_ConnectionEvents_,          0x00000400, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_ConnectionEventsVt_,         0x00000402, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_IRowPositionChange_,         0x0997a571, 0x126e, 0x11d0, 0x9f, 0x8a, 0x00, 0xa0, 0xc9, 0xa0, 0x63, 0x1e);
TT_GUID(IID_ADORecordsetConstruction_,   0x00000283, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_ADOConnectionConstruction15_,0x00000516, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_ADOConnectionConstruction_,  0x00000551, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID__Collection_,                0x00000512, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID__DynaCollection_,            0x00000513, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Properties_,                 0x00000504, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Fields15_,                   0x00000506, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Fields20_,                   0x0000054d, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Fields_,                     0x00000564, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Field20_,                    0x0000054c, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Field_,                      0x00000569, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_Parameters_,                 0x0000050d, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x6d, 0x2e, 0xa4);
TT_GUID(IID_IOpenRowset_,                0x0c733a69, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetInfo_,                0x0c733a55, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IColumnsInfo_,               0x0c733a11, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IAccessor_,                  0x0c733a8c, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowset_,                    0x0c733a7c, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetLocate_,              0x0c733a7d, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetScroll_,              0x0c733a7e, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetExactScroll_,         0x0c733a7f, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetFind_,                0x0c733a9d, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetChange_,              0x0c733a05, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetUpdate_,              0x0c733a6d, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetCurrentIndex_,        0x0c733abd, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IRowsetView_,                0x0c733a99, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IViewChapter_,               0x0c733a98, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IViewFilter_,                0x0c733a9b, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IChapteredRowset_,           0x0c733a93, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_ISessionProperties_,         0x0c733a85, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IBindResource_,              0x0c733ab1, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_ICreateRow_,                 0x0c733ab2, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IDBCreateCommand_,           0x0c733a1d, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IDBAsynchStatus_,            0x0c733a95, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IConvertType_,               0x0c733a88, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(DBPROPSET_DBINIT_,               0xc8b522bc, 0x5cf3, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(DBPROPSET_ROWSET_,               0xc8b522be, 0x5cf3, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(DBPROPSET_PROVIDERROWSET_,       0x497c60e1, 0x7123, 0x11cf, 0xb1, 0x71, 0x00, 0xaa, 0x00, 0x57, 0x59, 0x9e);
TT_GUID(DBPROPSET_MSDSDBINIT_,           0x55cb91a8, 0x5c7a, 0x11d1, 0xad, 0xad, 0x00, 0xc0, 0x4f, 0xc2, 0x98, 0x63);

#if !TT_64
#pragma pack(push, 2) /* oledb.h packs OLE DB structs to 2 on i386 */
#endif
struct DBID_ {
    union { GUID guid; GUID *pguid; } uGuid;
    DWORD eKind;
    union { WCHAR *pwszName; ULONG ulPropid; } uName;
};
struct DBPROP_ {
    DWORD dwPropertyID;
    DWORD dwOptions;
    DWORD dwStatus;
    DBID_ colid;
    VARIANT vValue;
};
struct DBPROPSET_ {
    DBPROP_ *rgProperties;
    ULONG cProperties;
    GUID guidPropertySet;
};
struct DBPROPIDSET_ {
    DWORD *rgPropertyIDs;
    ULONG cPropertyIDs;
    GUID guidPropertySet;
};
struct DBPROPINFO_ {
    WCHAR *pwszDescription;
    DWORD dwPropertyID;
    DWORD dwFlags;
    VARTYPE vtType;
    VARIANT vValues;
};
struct DBPROPINFOSET_ {
    DBPROPINFO_ *rgPropertyInfos;
    ULONG cPropertyInfos;
    GUID guidPropertySet;
};
struct DBCOLUMNINFO_ {
    WCHAR *pwszName;
    IUnknown *pTypeInfo;
    ULONG_PTR iOrdinal;
    DWORD dwFlags;
    ULONG_PTR ulColumnSize;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
    DBID_ columnid;
};
struct DBBINDING_ {
    ULONG_PTR iOrdinal;
    ULONG_PTR obValue;
    ULONG_PTR obLength;
    ULONG_PTR obStatus;
    IUnknown *pTypeInfo;
    void *pObject;
    void *pBindExt;
    DWORD dwPart;
    DWORD dwMemOwner;
    DWORD eParamIO;
    ULONG_PTR cbMaxLen;
    DWORD dwFlags;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
};
struct DBINDEXCOLUMNDESC_ {
    DBID_ *pColumnID;
    DWORD eIndexColOrder;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(DBID_) == (TT_64 ? 32 : 24), "DBID layout");
static_assert(sizeof(DBPROP_) == (TT_64 ? 72 : 52), "DBPROP layout");
static_assert(sizeof(DBPROPSET_) == (TT_64 ? 32 : 24), "DBPROPSET layout");
static_assert(sizeof(DBPROPIDSET_) == (TT_64 ? 32 : 24), "DBPROPIDSET layout");
static_assert(sizeof(DBPROPINFO_) == (TT_64 ? 48 : 30), "DBPROPINFO layout");
static_assert(sizeof(DBPROPINFOSET_) == (TT_64 ? 32 : 24), "DBPROPINFOSET layout");
static_assert(sizeof(DBCOLUMNINFO_) == (TT_64 ? 80 : 48), "DBCOLUMNINFO layout");
static_assert(sizeof(DBBINDING_) == (TT_64 ? 88 : 52), "DBBINDING layout");

struct ISupportErrorInfo_ : IUnknown {
    virtual HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) = 0;
};

struct IConnectionPoint_;
struct IEnumConnectionPoints_;
struct IEnumConnections_;

struct IConnectionPointContainer_ : IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(IEnumConnectionPoints_ **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ **ppCP) = 0;
};

struct IConnectionPoint_ : IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_ **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(IEnumConnections_ **ppEnum) = 0;
};

struct IEnumConnectionPoints_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG cConnections, IConnectionPoint_ **ppCP, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cConnections) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumConnectionPoints_ **ppEnum) = 0;
};

struct CONNECTDATA_ {
    IUnknown *pUnk;
    DWORD dwCookie;
};

struct IEnumConnections_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG cConnections, CONNECTDATA_ *rgcd, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cConnections) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumConnections_ **ppEnum) = 0;
};

template <class Owner>
class SimpleSupportErrorInfoTearOff final : public ISupportErrorInfo_ {
    Owner *p_;
public:
    explicit SimpleSupportErrorInfoTearOff(Owner *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return p_->AddRef(); }
    ULONG WINAPI Release() override { return p_->Release(); }
    HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
};

template <class Owner>
class P4NullDispatchTearOff final : public IDispatch {
    Owner *p_;
public:
    explicit P4NullDispatchTearOff(Owner *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return p_->AddRef(); }
    ULONG WINAPI Release() override { return p_->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(ITypeInfo *))) return E_POINTER;
        *ti = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return (HRESULT)0x80020006; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003; }
};

struct IPersistStream_p4 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
};

template <class Owner, const GUID *Clsid>
class P4PersistStreamTearOff final : public IPersistStream_p4 {
    Owner *p_;
public:
    explicit P4PersistStreamTearOff(Owner *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return p_->AddRef(); }
    ULONG WINAPI Release() override { return p_->Release(); }
    HRESULT WINAPI GetClassID(GUID *pclsid) override
    {
        if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID))) return E_POINTER;
        *pclsid = *Clsid;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(IUnknown *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Save(IUnknown *pStm, BOOL) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
        *pcbSize = 0;
        return S_OK;
    }
};

class SingleEnumConnectionsObj final : public tt::Com<SingleEnumConnectionsObj, IEnumConnections_> {
    std::vector<std::pair<DWORD, ComBox<IUnknown>>> items_;
    size_t idx_ = 0;
public:
    explicit SingleEnumConnectionsObj(std::vector<std::pair<DWORD, ComBox<IUnknown>>> items, size_t idx = 0)
        : items_(std::move(items)), idx_(idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumConnections_) {
            AddRef(); *out = static_cast<IEnumConnections_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG c, CONNECTDATA_ *rg, ULONG *fetched) override
    {
        size_t bytes = 0;
        if (c > 0 && (!rg || !tt::checked_mul((size_t)c, sizeof(CONNECTDATA_), &bytes) || !tt_mem_writable(rg, bytes)))
            return E_POINTER;
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (c > 1 && !fetched) return E_POINTER;
        ULONG n = 0;
        while (n < c && idx_ < items_.size()) {
            rg[n].dwCookie = items_[idx_].first;
            rg[n].pUnk = items_[idx_].second ? items_[idx_].second->ptr : nullptr;
            if (rg[n].pUnk) rg[n].pUnk->AddRef();
            idx_++; n++;
        }
        if (fetched) *fetched = n;
        return n == c ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG c) override
    {
        if (c > items_.size() - idx_) { idx_ = items_.size(); return S_FALSE; }
        idx_ += c;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumConnections_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        auto *o = new (std::nothrow) SingleEnumConnectionsObj(items_, idx_);
        if (!o) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = o;
        return S_OK;
    }
};

class SingleEnumCPObj final : public tt::Com<SingleEnumCPObj, IEnumConnectionPoints_> {
    ComBox<IConnectionPoint_> cp_;
    bool done_ = false;
public:
    explicit SingleEnumCPObj(IConnectionPoint_ *cp, bool done = false) : done_(done)
    {
        if (cp) { cp->AddRef(); cp_ = adopt_com(cp); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumConnectionPoints_) {
            AddRef(); *out = static_cast<IEnumConnectionPoints_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG c, IConnectionPoint_ **rg, ULONG *fetched) override
    {
        size_t bytes = 0;
        if (c > 0 && (!rg || !tt::checked_mul((size_t)c, sizeof(void *), &bytes) || !tt_mem_writable(rg, bytes)))
            return E_POINTER;
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (c > 1 && !fetched) return E_POINTER;
        ULONG n = 0;
        if (c > 0 && !done_ && cp_ && cp_->ptr) {
            cp_->ptr->AddRef();
            rg[0] = cp_->ptr;
            done_ = true;
            n = 1;
        }
        if (fetched) *fetched = n;
        return n == c ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG c) override
    {
        if (c == 0) return S_OK;
        if (!done_) { done_ = true; return c == 1 ? S_OK : S_FALSE; }
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { done_ = false; return S_OK; }
    HRESULT WINAPI Clone(IEnumConnectionPoints_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        auto *o = new (std::nothrow) SingleEnumCPObj(cp_ ? cp_->ptr : nullptr, done_);
        if (!o) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = o;
        return S_OK;
    }
};

template <class Owner>
class SingleCPCTearOff final : public IConnectionPointContainer_ {
    Owner *owner_;
    GUID iid_;
    GUID alt_iid_;
    bool has_alt_;

    class CPTearOff final : public IConnectionPoint_ {
        SingleCPCTearOff *cpc_;
    public:
        explicit CPTearOff(SingleCPCTearOff *c) : cpc_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            HRESULT hr = S_OK;
            const GUID *riid = tt_refiid_ptr(iid);
            if (!probe_qi_args(riid, out, &hr)) return hr;
            if (*riid == IID_IUnknown || *riid == IID_IConnectionPoint_) {
                AddRef(); *out = static_cast<IConnectionPoint_ *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return cpc_->owner_->AddRef(); }
        ULONG WINAPI Release() override { return cpc_->owner_->Release(); }
        HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
        {
            if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
            *pIID = cpc_->iid_;
            return S_OK;
        }
        HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_ **ppCPC) override
        {
            if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(void *))) return E_POINTER;
            cpc_->AddRef();
            *ppCPC = cpc_;
            return S_OK;
        }
        HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (!pUnkSink || !pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_POINTER;
            if (!tt_probe_com_slots(pUnkSink, {})) return E_INVALIDARG;
            IUnknown *sink = nullptr;
            HRESULT hr = E_NOINTERFACE;
            /* Win11 ADO ConnectionEvents CP prefers IID_ConnectionEventsVt first to match native sink QI order */
            if (cpc_->has_alt_) {
                tt::AppCall app;
                hr = pUnkSink->QueryInterface(cpc_->alt_iid_, (void **)&sink);
            }
            if (hr < 0 || !sink) {
                tt::AppCall app;
                hr = pUnkSink->QueryInterface(cpc_->iid_, (void **)&sink);
            }
            if (hr < 0 || !sink || !tt_probe_com_slots(sink, {})) {
                if (hr >= 0 && sink) tt::com_release_safe(sink);
                *pdwCookie = 0;
                return CONNECT_E_CANNOTCONNECT_;
            }
            ComBox<IUnknown> box = adopt_com(sink);
            pthread_mutex_lock(&cpc_->mu_);
            DWORD ck = cpc_->next_cookie_++;
            if (ck == 0) ck = cpc_->next_cookie_++;
            cpc_->sinks_.push_back({ ck, std::move(box) });
            pthread_mutex_unlock(&cpc_->mu_);
            *pdwCookie = ck;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            if (dwCookie == 0) return CONNECT_E_NOCONNECTION_;
            ComBox<IUnknown> drop;
            pthread_mutex_lock(&cpc_->mu_);
            bool found = false;
            for (auto it = cpc_->sinks_.begin(); it != cpc_->sinks_.end(); ++it) {
                if (it->first == dwCookie) {
                    drop = std::move(it->second);
                    cpc_->sinks_.erase(it);
                    found = true;
                    break;
                }
            }
            pthread_mutex_unlock(&cpc_->mu_);
            return found ? S_OK : CONNECT_E_NOCONNECTION_;
        }
        HRESULT WINAPI EnumConnections(IEnumConnections_ **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            pthread_mutex_lock(&cpc_->mu_);
            auto snap = cpc_->sinks_;
            pthread_mutex_unlock(&cpc_->mu_);
            auto *o = new (std::nothrow) SingleEnumConnectionsObj(std::move(snap));
            if (!o) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
            *ppEnum = o;
            return S_OK;
        }
    };

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<DWORD, ComBox<IUnknown>>> sinks_;
    DWORD next_cookie_ = 1;
    CPTearOff cp_{ this };
public:
    SingleCPCTearOff(Owner *o, const GUID &iid, const GUID *alt = nullptr)
        : owner_(o), iid_(iid), alt_iid_(alt ? *alt : GUID{}), has_alt_(alt != nullptr) {}
    ~SingleCPCTearOff()
    {
        sinks_.clear();
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI EnumConnectionPoints(IEnumConnectionPoints_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        auto *o = new (std::nothrow) SingleEnumCPObj(&cp_);
        if (!o) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = o;
        return S_OK;
    }
    HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ **ppCP) override
    {
        if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
        *ppCP = nullptr;
        const GUID *g = tt_refiid_ptr(riid);
        if (!tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        if (*g == iid_ || (has_alt_ && *g == alt_iid_)) {
            cp_.AddRef();
            *ppCP = &cp_;
            return S_OK;
        }
        return CONNECT_E_NOCONNECTION_;
    }
};

struct IOpenRowset_ : IUnknown {
    virtual HRESULT WINAPI OpenRowset(IUnknown *pUnkOuter, DBID_ *pTableID, DBID_ *pIndexID, const GUID &riid,
                                      ULONG cPropertySets, DBPROPSET_ rgPropertySets[], IUnknown **ppRowset) = 0;
};

struct IRowsetInfo_ : IUnknown {
    virtual HRESULT WINAPI GetProperties(ULONG cPropertyIDSets, const DBPROPIDSET_ rgPropertyIDSets[],
                                         ULONG *pcPropertySets, DBPROPSET_ **prgPropertySets) = 0;
    virtual HRESULT WINAPI GetReferencedRowset(ULONG_PTR iOrdinal, const GUID &riid, IUnknown **ppReferencedRowset) = 0;
    virtual HRESULT WINAPI GetSpecification(const GUID &riid, IUnknown **ppSpecification) = 0;
};

struct IColumnsInfo_ : IUnknown {
    virtual HRESULT WINAPI GetColumnInfo(ULONG_PTR *pcColumns, DBCOLUMNINFO_ **prgInfo, WCHAR **ppStringsBuffer) = 0;
    virtual HRESULT WINAPI MapColumnIDs(ULONG_PTR cColumnIDs, const DBID_ rgColumnIDs[], ULONG_PTR rgColumns[]) = 0;
};

struct IAccessor_ : IUnknown {
    virtual HRESULT WINAPI AddRefAccessor(ULONG_PTR hAccessor, DWORD *pcRefCount) = 0;
    virtual HRESULT WINAPI CreateAccessor(DWORD dwAccessorFlags, ULONG_PTR cBindings, const DBBINDING_ rgBindings[],
                                          ULONG_PTR cbRowSize, ULONG_PTR *phAccessor, DWORD rgStatus[]) = 0;
    virtual HRESULT WINAPI GetBindings(ULONG_PTR hAccessor, DWORD *pdwAccessorFlags, ULONG_PTR *pcBindings,
                                       DBBINDING_ **prgBindings) = 0;
    virtual HRESULT WINAPI ReleaseAccessor(ULONG_PTR hAccessor, DWORD *pcRefCount) = 0;
};

struct IRowset_ : IUnknown {
    virtual HRESULT WINAPI AddRefRows(ULONG_PTR cRows, const ULONG_PTR rghRows[], DWORD rgRefCounts[], DWORD rgRowStatus[]) = 0;
    virtual HRESULT WINAPI GetData(ULONG_PTR hRow, ULONG_PTR hAccessor, void *pData) = 0;
    virtual HRESULT WINAPI GetNextRows(ULONG_PTR hReserved, intptr_t lRowsOffset, intptr_t cRows,
                                       ULONG_PTR *pcRowsObtained, ULONG_PTR **prghRows) = 0;
    virtual HRESULT WINAPI ReleaseRows(ULONG_PTR cRows, const ULONG_PTR rghRows[], DWORD rgRowOptions[],
                                       DWORD rgRefCounts[], DWORD rgRowStatus[]) = 0;
    virtual HRESULT WINAPI RestartPosition(ULONG_PTR hReserved) = 0;
};

struct IRowsetLocate_ : IRowset_ {
    virtual HRESULT WINAPI Compare(ULONG_PTR hReserved, ULONG_PTR cbBookmark1, const BYTE *pBookmark1,
                                   ULONG_PTR cbBookmark2, const BYTE *pBookmark2, DWORD *pComparison) = 0;
    virtual HRESULT WINAPI GetRowsAt(ULONG_PTR hReserved1, ULONG_PTR hReserved2, ULONG_PTR cbBookmark,
                                     const BYTE *pBookmark, intptr_t lRowsOffset, intptr_t cRows,
                                     ULONG_PTR *pcRowsObtained, ULONG_PTR **prghRows) = 0;
    virtual HRESULT WINAPI GetRowsByBookmark(ULONG_PTR hReserved, ULONG_PTR cRows, const ULONG_PTR rgcbBookmarks[],
                                             const BYTE *rgpBookmarks[], ULONG_PTR rghRows[], DWORD rgRowStatus[]) = 0;
    virtual HRESULT WINAPI Hash(ULONG_PTR hReserved, ULONG_PTR cBookmarks, const ULONG_PTR rgcbBookmarks[],
                                const BYTE *rgpBookmarks[], ULONG_PTR rgHashedValues[], DWORD rgBookmarkStatus[]) = 0;
};

struct IRowsetScroll_ : IRowsetLocate_ {
    virtual HRESULT WINAPI GetApproximatePosition(ULONG_PTR hReserved, ULONG_PTR cbBookmark, const BYTE *pBookmark,
                                                  ULONG_PTR *pulPosition, ULONG_PTR *pcRows) = 0;
    virtual HRESULT WINAPI GetRowsAtRatio(ULONG_PTR hReserved1, ULONG_PTR hReserved2, ULONG_PTR ulNumerator,
                                          ULONG_PTR ulDenominator, intptr_t cRows, ULONG_PTR *pcRowsObtained,
                                          ULONG_PTR **prghRows) = 0;
};

struct IRowsetExactScroll_ : IRowsetScroll_ {
    virtual HRESULT WINAPI GetExactPosition(ULONG_PTR hChapter, ULONG_PTR cbBookmark, const BYTE *pBookmark,
                                            ULONG_PTR *pulPosition, ULONG_PTR *pcRows) = 0;
};

struct IDBProperties_ : IUnknown {
    virtual HRESULT WINAPI GetProperties(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                         ULONG *pcPropertySets, void **prgPropertySets) = 0;
    virtual HRESULT WINAPI GetPropertyInfo(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                           ULONG *pcPropertyInfoSets, void **prgPropertyInfoSets,
                                           WCHAR **ppDescBuffer) = 0;
    virtual HRESULT WINAPI SetProperties(ULONG cPropertySets, void *rgPropertySets) = 0;
};

struct IRowsetChange_ : IUnknown {
    virtual HRESULT WINAPI DeleteRows(ULONG_PTR hChapter, ULONG_PTR cRows, const ULONG_PTR rghRows[], DWORD rgRowStatus[]) = 0;
    virtual HRESULT WINAPI SetData(ULONG_PTR hRow, ULONG_PTR hAccessor, void *pData) = 0;
    virtual HRESULT WINAPI InsertRow(ULONG_PTR hChapter, ULONG_PTR hAccessor, void *pData, ULONG_PTR *phRow) = 0;
};

struct IRowsetUpdate_ : IRowsetChange_ {
    virtual HRESULT WINAPI GetOriginalData(ULONG_PTR hRow, ULONG_PTR hAccessor, void *pData) = 0;
    virtual HRESULT WINAPI GetPendingRows(ULONG_PTR hChapter, DWORD dwRowStatus, ULONG_PTR *pcPendingRows,
                                          ULONG_PTR **prgPendingRows, DWORD **prgPendingStatus) = 0;
    virtual HRESULT WINAPI GetRowStatus(ULONG_PTR hChapter, ULONG_PTR cRows, const ULONG_PTR rghRows[], DWORD rgPendingStatus[]) = 0;
    virtual HRESULT WINAPI Undo(ULONG_PTR hChapter, ULONG_PTR cRows, const ULONG_PTR rghRows[],
                                ULONG_PTR *pcRowsUndone, ULONG_PTR **prgRowsUndone, DWORD **prgRowStatus) = 0;
    virtual HRESULT WINAPI Update(ULONG_PTR hChapter, ULONG_PTR cRows, const ULONG_PTR rghRows[],
                                  ULONG_PTR *pcRows, ULONG_PTR **prgRows, DWORD **prgRowStatus) = 0;
};

struct IRowsetIndex_ : IUnknown {
    virtual HRESULT WINAPI GetIndexInfo(ULONG_PTR *pcKeyColumns, DBINDEXCOLUMNDESC_ **prgIndexColumnDesc,
                                        ULONG *pcIndexPropertySets, DBPROPSET_ **prgIndexPropertySets) = 0;
    virtual HRESULT WINAPI Seek(ULONG_PTR hAccessor, ULONG_PTR cKeyValues, void *pData, DWORD dwSeekOptions) = 0;
    virtual HRESULT WINAPI SetRange(ULONG_PTR hAccessor, ULONG_PTR cStartKeyColumns, void *pStartData,
                                    ULONG_PTR cEndKeyColumns, void *pEndData, DWORD dwRangeOptions) = 0;
};

struct IRowsetCurrentIndex_ : IRowsetIndex_ {
    virtual HRESULT WINAPI GetIndex(DBID_ **ppIndexID) = 0;
    virtual HRESULT WINAPI SetIndex(DBID_ *pIndexID) = 0;
};

struct IRowsetView_ : IUnknown {
    virtual HRESULT WINAPI CreateView(IUnknown *pUnkOuter, const GUID &riid, IUnknown **ppView) = 0;
    virtual HRESULT WINAPI GetView(ULONG_PTR hChapter, const GUID &riid, ULONG_PTR *phChapterSource, IUnknown **ppView) = 0;
};

struct IViewChapter_ : IUnknown {
    virtual HRESULT WINAPI GetSpecification(const GUID &riid, IUnknown **ppRowset) = 0;
    virtual HRESULT WINAPI OpenViewChapter(ULONG_PTR hSource, ULONG_PTR *phViewChapter) = 0;
};

struct IViewFilter_ : IUnknown {
    virtual HRESULT WINAPI GetFilter(ULONG_PTR hAccessor, ULONG_PTR *pcRows, DWORD *pCompareOps[], void *pCriteriaData) = 0;
    virtual HRESULT WINAPI GetFilterBindings(ULONG_PTR *pcBindings, DBBINDING_ **prgBindings) = 0;
    virtual HRESULT WINAPI SetFilter(ULONG_PTR hAccessor, ULONG_PTR cRows, DWORD CompareOps[], void *pCriteriaData) = 0;
};

struct IChapteredRowset_ : IUnknown {
    virtual HRESULT WINAPI AddRefChapter(ULONG_PTR hChapter, DWORD *pcRefCount) = 0;
    virtual HRESULT WINAPI ReleaseChapter(ULONG_PTR hChapter, DWORD *pcRefCount) = 0;
};

struct IRowsetFind_ : IUnknown {
    virtual HRESULT WINAPI FindNextRow(ULONG_PTR hChapter, ULONG_PTR hAccessor, void *pFindValue, DWORD CompareOp,
                                       ULONG_PTR cbBookmark, const BYTE *pBookmark, intptr_t lRowsOffset,
                                       intptr_t cRows, ULONG_PTR *pcRowsObtained, ULONG_PTR **prghRows) = 0;
};

struct ADOConnectionConstruction15_ : tt::IUnknown {
    virtual HRESULT WINAPI get_DSO(tt::IUnknown **ppDSO) = 0;
    virtual HRESULT WINAPI get_Session(tt::IUnknown **ppSession) = 0;
    virtual HRESULT WINAPI WrapDSOandSession(tt::IUnknown *pDSO, tt::IUnknown *pSession) = 0;
};

struct ADORecordsetConstruction_ : IDispatch {
    virtual HRESULT WINAPI get_Rowset(IUnknown **row_set) = 0;
    virtual HRESULT WINAPI put_Rowset(IUnknown *row_set) = 0;
    virtual HRESULT WINAPI get_Chapter(ADO_LONGPTR_ *chapter) = 0;
    virtual HRESULT WINAPI put_Chapter(ADO_LONGPTR_ chapter) = 0;
    virtual HRESULT WINAPI get_RowPosition(IUnknown **row_pos) = 0;
    virtual HRESULT WINAPI put_RowPosition(IUnknown *row_pos) = 0;
};

struct _Collection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI _NewEnum(IUnknown **object) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
};

struct _DynaCollection_ : _Collection_ {
    virtual HRESULT WINAPI Append(IDispatch *object) = 0;
    virtual HRESULT WINAPI Delete(VARIANT index) = 0;
};

struct Property_ : IDispatch {
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT val) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *str) = 0;
    virtual HRESULT WINAPI get_Type(LONG *type) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *attributes) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG attributes) = 0;
};

struct Properties_ : _Collection_ {
    virtual HRESULT WINAPI get_Item(VARIANT index, Property_ **object) = 0;
};

struct Field20_ : _ADO_ {
    virtual HRESULT WINAPI get_ActualSize(ADO_LONGPTR_ *size) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *attrs) = 0;
    virtual HRESULT WINAPI get_DefinedSize(ADO_LONGPTR_ *size) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *str) = 0;
    virtual HRESULT WINAPI get_Type(LONG *type) = 0;
    virtual HRESULT WINAPI get_Value(VARIANT *val) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT val) = 0;
    virtual HRESULT WINAPI get_Precision(BYTE *precision) = 0;
    virtual HRESULT WINAPI get_NumericScale(BYTE *scale) = 0;
    virtual HRESULT WINAPI AppendChunk(VARIANT data) = 0;
    virtual HRESULT WINAPI GetChunk(LONG length, VARIANT *var) = 0;
    virtual HRESULT WINAPI get_OriginalValue(VARIANT *val) = 0;
    virtual HRESULT WINAPI get_UnderlyingValue(VARIANT *val) = 0;
    virtual HRESULT WINAPI get_DataFormat(IUnknown **format) = 0;
    virtual HRESULT WINAPI putref_DataFormat(IUnknown *format) = 0;
    virtual HRESULT WINAPI put_Precision(BYTE precision) = 0;
    virtual HRESULT WINAPI put_NumericScale(BYTE scale) = 0;
    virtual HRESULT WINAPI put_Type(LONG type) = 0;
    virtual HRESULT WINAPI put_DefinedSize(ADO_LONGPTR_ size) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG attrs) = 0;
};

struct Field_ : Field20_ {
    virtual HRESULT WINAPI get_Status(LONG *status) = 0;
};

struct Fields15_ : _Collection_ {
    virtual HRESULT WINAPI get_Item(VARIANT index, Field_ **object) = 0;
};

struct Fields20_ : Fields15_ {
    virtual HRESULT WINAPI _Append(BSTR name, LONG type, ADO_LONGPTR_ size, LONG attr) = 0;
    virtual HRESULT WINAPI Delete(VARIANT index) = 0;
};

struct Fields_ : Fields20_ {
    virtual HRESULT WINAPI Append(BSTR name, LONG type, ADO_LONGPTR_ size, LONG attr, VARIANT value) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI Resync(LONG resync_values) = 0;
    virtual HRESULT WINAPI CancelUpdate() = 0;
};

struct Parameters_ : _DynaCollection_ {
    virtual HRESULT WINAPI get_Item(VARIANT index, _Parameter_ **object) = 0;
};

static constexpr tt::DispMember kADOProperties[] = {
    TT_DISP_GET(Properties_, Count, 1),
    tt::disp_method<&Properties_::_NewEnum>("_NewEnum", tt::DISPID_NEWENUM_),
    TT_DISP_METHOD(Properties_, Refresh, "", 2),
    tt::disp_get<&Properties_::get_Item>("Item Index", 0),
};
static constexpr tt::DispTable kADOPropertiesTable = { kADOProperties, std::size(kADOProperties) };

static constexpr tt::DispMember kADOField[] = {
    TT_DISP_GET(Field_, Properties, 500),
    TT_DISP_GET(Field_, ActualSize, 1109),
    TT_DISP_PROP(Field_, Attributes, 1114),
    TT_DISP_PROP(Field_, DefinedSize, 1103),
    TT_DISP_GET(Field_, Name, 1100),
    TT_DISP_PROP(Field_, Type, 1102),
    TT_DISP_PROP(Field_, Value, 0),
    TT_DISP_PROP(Field_, Precision, 1112),
    TT_DISP_PROP(Field_, NumericScale, 1113),
    TT_DISP_METHOD(Field_, AppendChunk, " Data", 1107),
    TT_DISP_METHOD(Field_, GetChunk, " Length", 1108),
    TT_DISP_GET(Field_, OriginalValue, 1104),
    TT_DISP_GET(Field_, UnderlyingValue, 1105),
    TT_DISP_GET(Field_, DataFormat, 1115),
    tt::disp_putref<&Field_::putref_DataFormat>("DataFormat", 1115),
    TT_DISP_GET(Field_, Status, 1116),
};
static constexpr tt::DispTable kADOFieldTable = { kADOField, std::size(kADOField) };

static constexpr tt::DispMember kADOFields[] = {
    TT_DISP_GET(Fields_, Count, 1),
    tt::disp_method<&Fields_::_NewEnum>("_NewEnum", tt::DISPID_NEWENUM_),
    TT_DISP_METHOD(Fields_, Refresh, "", 2),
    tt::disp_get<&Fields_::get_Item>("Item Index", 0),
    TT_DISP_METHOD(Fields_, _Append, " Name Type DefinedSize=0 Attrib=-1", 3),
    TT_DISP_METHOD(Fields_, Delete, " Index", 4),
    TT_DISP_METHOD(Fields_, Append, " Name Type DefinedSize=0 Attrib=-1 FieldValue?", 5),
    TT_DISP_METHOD(Fields_, Update, "", 6),
    TT_DISP_METHOD(Fields_, Resync, " ResyncValues=2", 7),
    TT_DISP_METHOD(Fields_, CancelUpdate, "", 8),
};
static constexpr tt::DispTable kADOFieldsTable = { kADOFields, std::size(kADOFields) };

static constexpr tt::DispMember kADOParameters[] = {
    TT_DISP_GET(Parameters_, Count, 1),
    tt::disp_method<&Parameters_::_NewEnum>("_NewEnum", tt::DISPID_NEWENUM_),
    TT_DISP_METHOD(Parameters_, Refresh, "", 2),
    TT_DISP_METHOD(Parameters_, Append, " Object", 3),
    TT_DISP_METHOD(Parameters_, Delete, " Index", 4),
    tt::disp_get<&Parameters_::get_Item>("Item Index", 0),
};
static constexpr tt::DispTable kADOParametersTable = { kADOParameters, std::size(kADOParameters) };

class ADOPropertiesObj final : public tt::Com<ADOPropertiesObj, Properties_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__Collection_ || *riid == IID_Properties_) {
            AddRef(); *out = static_cast<Properties_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(Properties_, kADOPropertiesTable)
    HRESULT WINAPI get_Count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI _NewEnum(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *en = new (std::nothrow) SimpleEnumVariantObj();
        if (!en) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = en; return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI get_Item(VARIANT, Property_ **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = nullptr; return AD_ERR_ITEMNOTFOUND_; }
};

struct ADOErrors_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *c) = 0;
    virtual HRESULT WINAPI _NewEnum(IUnknown **o) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI get_Item(VARIANT index, IUnknown **o) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

static constexpr tt::DispMember kADOErrors[] = {
    TT_DISP_GET(ADOErrors_, Count, 1),
    tt::disp_method<&ADOErrors_::_NewEnum>("_NewEnum", tt::DISPID_NEWENUM_),
    TT_DISP_METHOD(ADOErrors_, Refresh, "", 2),
    tt::disp_get<&ADOErrors_::get_Item>("Item Index", 0),
    TT_DISP_METHOD(ADOErrors_, Clear, "", 3),
};
static constexpr tt::DispTable kADOErrorsTable = { kADOErrors, std::size(kADOErrors) };

class ADOErrorsObj final : public tt::Com<ADOErrorsObj, ADOErrors_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__Collection_) {
            AddRef(); *out = static_cast<ADOErrors_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(ADOErrors_, kADOErrorsTable)
    HRESULT WINAPI get_Count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI _NewEnum(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *en = new (std::nothrow) SimpleEnumVariantObj();
        if (!en) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = en; return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI get_Item(VARIANT, IUnknown **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = nullptr; return AD_ERR_ITEMNOTFOUND_; }
    HRESULT WINAPI Clear() override { return S_OK; }
};

class ADORecordsetObj;

class ADOFieldObj final : public tt::Com<ADOFieldObj, Field_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string name_;
    LONG type_ = 0;
    ADO_LONGPTR_ size_ = 0;
    LONG attrs_ = 0;
    BYTE prec_ = 0;
    BYTE scale_ = 0;
    ULONG_PTR col_ord_ = 0;
    size_t field_idx_ = 0;
    ADORecordsetObj *rs_ = nullptr; /* non-owning; cleared on Recordset Close/dtor */
    bool detached_ = false;
    VarBox value_;
    ComBox<IUnknown> fmt_;
    SimpleSupportErrorInfoTearOff<ADOFieldObj> sei_{ this };
public:
    ADOFieldObj(std::u16string name, LONG type, ADO_LONGPTR_ sz, LONG attrs, BYTE prec = 0, BYTE scale = 0,
                ADORecordsetObj *rs = nullptr, ULONG_PTR col_ord = 0, size_t field_idx = 0)
        : name_(std::move(name)), type_(type), size_(sz), attrs_(attrs), prec_(prec), scale_(scale),
          col_ord_(col_ord), field_idx_(field_idx), rs_(rs) {}
    ~ADOFieldObj() { pthread_mutex_destroy(&mu_); }

    void detach()
    {
        pthread_mutex_lock(&mu_);
        rs_ = nullptr;
        detached_ = true;
        pthread_mutex_unlock(&mu_);
    }
    void set_owner(ADORecordsetObj *rs, ULONG_PTR ord, size_t idx)
    {
        pthread_mutex_lock(&mu_);
        rs_ = rs;
        col_ord_ = ord;
        field_idx_ = idx;
        pthread_mutex_unlock(&mu_);
    }
    void set_field_index(size_t idx)
    {
        pthread_mutex_lock(&mu_);
        field_idx_ = idx;
        pthread_mutex_unlock(&mu_);
    }
    ULONG_PTR col_ordinal()
    {
        pthread_mutex_lock(&mu_); ULONG_PTR o = col_ord_; pthread_mutex_unlock(&mu_);
        return o;
    }
    size_t field_index()
    {
        pthread_mutex_lock(&mu_); size_t idx = field_idx_; pthread_mutex_unlock(&mu_);
        return idx;
    }
    LONG ado_type()
    {
        pthread_mutex_lock(&mu_); LONG t = type_; pthread_mutex_unlock(&mu_);
        return t;
    }
    std::u16string name_copy()
    {
        pthread_mutex_lock(&mu_); std::u16string n = name_; pthread_mutex_unlock(&mu_);
        return n;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ ||
            *riid == IID_Field20_ || *riid == IID_Field_) {
            AddRef(); *out = static_cast<Field_ *>(this); return S_OK;
        }
        if (*riid == IID_ISupportErrorInfo_) {
            AddRef(); *out = static_cast<ISupportErrorInfo_ *>(&sei_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(Field_, kADOFieldTable)
    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_ActualSize(ADO_LONGPTR_ *s) override { if (!s || !tt_mem_writable(s, sizeof(ADO_LONGPTR_))) return E_POINTER; *s = tt::locked_copy(mu_, size_); return S_OK; }
    HRESULT WINAPI get_Attributes(LONG *a) override { if (!a || !tt_mem_writable(a, sizeof(LONG))) return E_POINTER; *a = tt::locked_copy(mu_, attrs_); return S_OK; }
    HRESULT WINAPI get_DefinedSize(ADO_LONGPTR_ *s) override { if (!s || !tt_mem_writable(s, sizeof(ADO_LONGPTR_))) return E_POINTER; *s = tt::locked_copy(mu_, size_); return S_OK; }
    HRESULT WINAPI get_Name(BSTR *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool det = detached_;
        std::u16string n = name_;
        pthread_mutex_unlock(&mu_);
        if (det) { *s = nullptr; return AD_ERR_OBJECTNOTSET_; }
        return copy_bstr_out(n, s);
    }
    HRESULT WINAPI get_Type(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, type_); return S_OK; }
    HRESULT WINAPI get_Value(VARIANT *v) override;
    HRESULT WINAPI put_Value(VARIANT v) override;
    HRESULT WINAPI get_Precision(BYTE *p) override { if (!p || !tt_mem_writable(p, 1)) return E_POINTER; *p = tt::locked_copy(mu_, prec_); return S_OK; }
    HRESULT WINAPI get_NumericScale(BYTE *s) override { if (!s || !tt_mem_writable(s, 1)) return E_POINTER; *s = tt::locked_copy(mu_, scale_); return S_OK; }
    HRESULT WINAPI AppendChunk(VARIANT) override { return S_OK; }
    HRESULT WINAPI GetChunk(LONG, VARIANT *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(v); return S_OK; }
    HRESULT WINAPI get_OriginalValue(VARIANT *v) override { return get_Value(v); }
    HRESULT WINAPI get_UnderlyingValue(VARIANT *v) override { return get_Value(v); }
    HRESULT WINAPI get_DataFormat(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = fmt_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *o = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI putref_DataFormat(IUnknown *f) override
    {
        if (f && !tt_probe_com_slots(f, {})) return E_INVALIDARG;
        if (f) { tt::AppCall app; f->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(f), old;
        if (f && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(fmt_); fmt_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Precision(BYTE p) override { pthread_mutex_lock(&mu_); prec_ = p; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_NumericScale(BYTE s) override { pthread_mutex_lock(&mu_); scale_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_Type(LONG t) override { pthread_mutex_lock(&mu_); type_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_DefinedSize(ADO_LONGPTR_ s) override { pthread_mutex_lock(&mu_); size_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_Attributes(LONG a) override { pthread_mutex_lock(&mu_); attrs_ = a; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Status(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = 0; return S_OK; }
};

static bool ado_variant_to_index(const VARIANT *index, LONG *out)
{
    VARIANT owned;
    if (safe_copy_variant_ind(index, &owned) < 0) return false;
    if (owned.vt == VT_EMPTY || owned.vt == VT_NULL || owned.vt == VT_ERROR ||
        owned.vt == VT_BSTR || owned.vt == VT_UNKNOWN || owned.vt == VT_DISPATCH ||
        (owned.vt & VT_ARRAY)) {
        tt_VariantClear(&owned);
        return false;
    }
    VARIANT iv; tt_VariantInit(&iv);
    HRESULT hr = tt_VariantChangeType(&iv, &owned, 0, VT_I4);
    tt_VariantClear(&owned);
    if (hr < 0) return false;
    *out = iv.lVal;
    return true;
}

class ADOFieldsObj final : public tt::Com<ADOFieldsObj, Fields_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComBox<ADOFieldObj>> items_;
    ADORecordsetObj *rs_ = nullptr; /* non-owning; cleared on Recordset dtor */
    SimpleSupportErrorInfoTearOff<ADOFieldsObj> sei_{ this };
public:
    explicit ADOFieldsObj(ADORecordsetObj *rs = nullptr) : rs_(rs) {}
    ~ADOFieldsObj() { pthread_mutex_destroy(&mu_); }

    void detach_owner()
    {
        std::vector<ComBox<ADOFieldObj>> snap;
        pthread_mutex_lock(&mu_);
        rs_ = nullptr;
        snap = items_;
        pthread_mutex_unlock(&mu_);
        for (auto &it : snap) if (it && it->ptr) it->ptr->detach();
    }

    void clear()
    {
        std::vector<ComBox<ADOFieldObj>> old;
        pthread_mutex_lock(&mu_); old = std::move(items_); pthread_mutex_unlock(&mu_);
        for (auto &it : old) if (it && it->ptr) it->ptr->detach();
    }

    bool find_field(const std::u16string &name, ULONG_PTR *out_ord, size_t *out_idx)
    {
        pthread_mutex_lock(&mu_);
        auto snap = items_;
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < snap.size(); i++) {
            if (snap[i] && snap[i]->ptr && ascii_ieq(snap[i]->ptr->name_copy(), name)) {
                if (out_ord) *out_ord = snap[i]->ptr->col_ordinal();
                if (out_idx) *out_idx = i;
                return true;
            }
        }
        return false;
    }

    bool get_field_by_index(size_t idx, ULONG_PTR *out_ord)
    {
        pthread_mutex_lock(&mu_);
        ComBox<ADOFieldObj> f = (idx < items_.size()) ? items_[idx] : ComBox<ADOFieldObj>{};
        pthread_mutex_unlock(&mu_);
        if (!f || !f->ptr) return false;
        if (out_ord) *out_ord = f->ptr->col_ordinal();
        return true;
    }

    void replace_from_columns(const DBCOLUMNINFO_ *cols, ULONG_PTR n, ADORecordsetObj *rs)
    {
        std::vector<ComBox<ADOFieldObj>> next;
        size_t idx = 0;
        for (ULONG_PTR i = 0; i < n; i++) {
            if (cols[i].iOrdinal == 0) continue; /* bookmark column */
            std::u16string nm;
            if (cols[i].pwszName) safe_read_wstr(cols[i].pwszName, &nm, true);
            LONG ado_type = (LONG)cols[i].wType;
            auto *f = new (std::nothrow) ADOFieldObj(std::move(nm), ado_type, (ADO_LONGPTR_)cols[i].ulColumnSize,
                                                     (LONG)cols[i].dwFlags, cols[i].bPrecision, cols[i].bScale,
                                                     rs, cols[i].iOrdinal, idx++);
            if (f) next.push_back(adopt_com(f));
        }
        std::vector<ComBox<ADOFieldObj>> old;
        pthread_mutex_lock(&mu_); old = std::move(items_); items_ = std::move(next); pthread_mutex_unlock(&mu_);
        for (auto &it : old) if (it && it->ptr) it->ptr->detach();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        /* Win11: Fields does NOT expose IID__Collection (msado15.c:2493) */
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ ||
            *riid == IID_Fields15_ || *riid == IID_Fields20_ || *riid == IID_Fields_) {
            AddRef(); *out = static_cast<Fields_ *>(this); return S_OK;
        }
        if (*riid == IID_ISupportErrorInfo_) {
            AddRef(); *out = static_cast<ISupportErrorInfo_ *>(&sei_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(Fields_, kADOFieldsTable)
    void lazy_load_columns();
    HRESULT WINAPI get_Count(LONG *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER;
        lazy_load_columns();
        LONG n = 0; { tt::ScopedLock l(mu_); n = (LONG)items_.size(); } *c = n;
        return S_OK;
    }
    HRESULT WINAPI _NewEnum(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        *o = nullptr;
        lazy_load_columns();
        std::vector<ComBox<ADOFieldObj>> snap;
        pthread_mutex_lock(&mu_); snap = items_; pthread_mutex_unlock(&mu_);
        std::vector<VarBox> vars;
        vars.reserve(snap.size());
        for (auto &it : snap) {
            if (!it || !it->ptr) continue;
            VARIANT v; tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            it->ptr->AddRef();
            v.pdispVal = static_cast<IDispatch *>(it->ptr);
            vars.push_back(adopt_var(v));
        }
        auto *en = new (std::nothrow) SimpleEnumVariantObj(std::move(vars));
        if (!en) return E_OUTOFMEMORY;
        *o = static_cast<IUnknown *>(en);
        return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI get_Item(VARIANT index, Field_ **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(Field_ *))) return E_POINTER;
        *o = nullptr;
        lazy_load_columns();
        pthread_mutex_lock(&mu_);
        auto snap = items_;
        pthread_mutex_unlock(&mu_);
        if (index.vt == VT_BSTR && index.bstrVal) {
            std::u16string want;
            if (!safe_read_wstr(index.bstrVal, &want, true)) return E_INVALIDARG;
            for (auto &it : snap) {
                if (it && it->ptr && ascii_ieq(it->ptr->name_copy(), want)) {
                    it->ptr->AddRef();
                    *o = it->ptr;
                    return S_OK;
                }
            }
            return AD_ERR_ITEMNOTFOUND_;
        }
        LONG idx = 0;
        if (ado_variant_to_index(&index, &idx)) {
            if (idx < 0 || (size_t)idx >= snap.size() || !snap[(size_t)idx] || !snap[(size_t)idx]->ptr)
                return AD_ERR_ITEMNOTFOUND_;
            snap[(size_t)idx]->ptr->AddRef();
            *o = snap[(size_t)idx]->ptr;
            return S_OK;
        }
        return AD_ERR_ITEMNOTFOUND_;
    }
    HRESULT WINAPI _Append(BSTR name, LONG type, ADO_LONGPTR_ size, LONG attr) override
    {
        VARIANT empty; tt_VariantInit(&empty);
        return Append(name, type, size, attr, empty);
    }
    HRESULT WINAPI Delete(VARIANT index) override
    {
        LONG idx = 0;
        if (!ado_variant_to_index(&index, &idx)) return AD_ERR_ITEMNOTFOUND_;
        ComBox<ADOFieldObj> drop;
        std::vector<std::pair<ComBox<ADOFieldObj>, size_t>> reindex;
        pthread_mutex_lock(&mu_);
        if (idx >= 0 && (size_t)idx < items_.size()) {
            drop = std::move(items_[(size_t)idx]);
            items_.erase(items_.begin() + idx);
            for (size_t i = (size_t)idx; i < items_.size(); i++) {
                if (items_[i] && items_[i]->ptr) reindex.push_back({ items_[i], i });
            }
            pthread_mutex_unlock(&mu_);
            if (drop && drop->ptr) drop->ptr->detach();
            for (auto &kv : reindex) kv.first->ptr->set_field_index(kv.second);
            return S_OK;
        }
        pthread_mutex_unlock(&mu_);
        return AD_ERR_ITEMNOTFOUND_;
    }
    HRESULT WINAPI Append(BSTR name, LONG type, ADO_LONGPTR_ size, LONG attr, VARIANT value) override
    {
        std::u16string nm;
        if (!safe_read_wstr(name, &nm, true)) return E_INVALIDARG;
        LONG eff_attr = (attr == -1 /* adFldUnspecified */) ? 0 : attr;
        pthread_mutex_lock(&mu_);
        ADORecordsetObj *owner = rs_;
        size_t idx = items_.size();
        pthread_mutex_unlock(&mu_);
        auto *f = new (std::nothrow) ADOFieldObj(std::move(nm), type, size, eff_attr, 0, 0, owner, idx + 1, idx);
        if (!f) return E_OUTOFMEMORY;
        if (value.vt != VT_EMPTY && value.vt != VT_ERROR) f->put_Value(value);
        ComBox<ADOFieldObj> box = adopt_com(f);
        pthread_mutex_lock(&mu_);
        f->set_owner(rs_, items_.size() + 1, items_.size());
        items_.push_back(std::move(box));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI Resync(LONG) override { return S_OK; }
    HRESULT WINAPI CancelUpdate() override { return S_OK; }
};

class ADOParametersObj final : public tt::Com<ADOParametersObj, Parameters_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComBox<_Parameter_>> items_;
public:
    ~ADOParametersObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__Collection_ ||
            *riid == IID__DynaCollection_ || *riid == IID_Parameters_) {
            AddRef(); *out = static_cast<Parameters_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(Parameters_, kADOParametersTable)
    HRESULT WINAPI get_Count(LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER; LONG n = 0; { tt::ScopedLock l(mu_); n = (LONG)items_.size(); } *c = n; return S_OK; }
    HRESULT WINAPI _NewEnum(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        *o = nullptr;
        auto *snap = new (std::nothrow) std::vector<ComBox<_Parameter_>>();
        if (!snap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<std::vector<ComBox<_Parameter_>> *>(p); });
        pthread_mutex_lock(&mu_); *snap = items_; pthread_mutex_unlock(&mu_);
        auto *vars = new (std::nothrow) std::vector<VarBox>();
        if (!vars) { snap_undo.end(); delete snap; return E_OUTOFMEMORY; }
        tt::UnwindUndo vars_undo(vars, [](void *p) { delete static_cast<std::vector<VarBox> *>(p); });
        vars->reserve(snap->size());
        for (auto &it : *snap) {
            if (!it || !it->ptr) continue;
            VARIANT v; tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            { tt::AppCall app; it->ptr->AddRef(); }
            v.pdispVal = static_cast<IDispatch *>(it->ptr);
            VarBox vb = adopt_var(v);
            if (!vb) { vars_undo.end(); delete vars; snap_undo.end(); delete snap; return E_OUTOFMEMORY; }
            vars->push_back(std::move(vb));
        }
        auto *en = new (std::nothrow) SimpleEnumVariantObj(std::move(*vars));
        vars_undo.end(); delete vars;
        snap_undo.end(); delete snap;
        if (!en) return E_OUTOFMEMORY;
        *o = static_cast<IUnknown *>(en);
        return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI Append(IDispatch *obj) override
    {
        if (!obj || !tt_probe_com_slots(obj, {})) return E_INVALIDARG;
        _Parameter_ *p = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = obj->QueryInterface(IID__Parameter_, (void **)&p); }
        if (hr < 0 || !p) return hr < 0 ? hr : E_INVALIDARG;
        if (!tt_probe_com_slots(p, {})) { tt::com_release_safe(p); return E_INVALIDARG; }
        ComBox<_Parameter_> box = adopt_com(p);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        items_.push_back(std::move(box));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Delete(VARIANT index) override
    {
        LONG idx = 0;
        if (!ado_variant_to_index(&index, &idx)) return AD_ERR_ITEMNOTFOUND_;
        ComBox<_Parameter_> drop;
        pthread_mutex_lock(&mu_);
        if (idx >= 0 && (size_t)idx < items_.size()) {
            drop = std::move(items_[(size_t)idx]);
            items_.erase(items_.begin() + idx);
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pthread_mutex_unlock(&mu_);
        return AD_ERR_ITEMNOTFOUND_;
    }
    HRESULT WINAPI get_Item(VARIANT index, _Parameter_ **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(_Parameter_ *))) return E_POINTER;
        *o = nullptr;
        LONG idx = 0;
        if (!ado_variant_to_index(&index, &idx)) return AD_ERR_ITEMNOTFOUND_;
        ComBox<_Parameter_> b;
        pthread_mutex_lock(&mu_);
        if (idx >= 0 && (size_t)idx < items_.size()) b = items_[(size_t)idx];
        pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) {
            { tt::AppCall app; b_pin.ptr()->AddRef(); }
            *o = b_pin.ptr();
            return S_OK;
        }
        return AD_ERR_ITEMNOTFOUND_;
    }
};

/* Helper: create a 1-column bookmark accessor (iOrdinal=0, DBTYPE_I4, VALUE|LENGTH|STATUS) */
struct BmRowBuf_ {
    int32_t val;
    ULONG_PTR len;
    DWORD status;
};
static ULONG_PTR oledb_create_bm_accessor(IUnknown *raw)
{
    tt::CallRefs refs;
    IAccessor_ *acc = qi_guest<IAccessor_>(raw, IID_IAccessor_, {4});
    if (!acc) return 0;
    hold_com_safe(refs, acc);
    DBBINDING_ b{};
    b.iOrdinal = 0;
    b.obValue = offsetof(BmRowBuf_, val);
    b.obLength = offsetof(BmRowBuf_, len);
    b.obStatus = offsetof(BmRowBuf_, status);
    b.dwPart = 7 /* DBPART_VALUE | DBPART_LENGTH | DBPART_STATUS */;
    b.dwMemOwner = 0 /* DBMEMOWNER_CLIENTOWNED */;
    b.cbMaxLen = sizeof(int32_t);
    b.wType = 3 /* DBTYPE_I4 */;
    ULONG_PTR hacc = 0;
    { tt::AppCall app; acc->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 1, &b, 0, &hacc, nullptr); }
    return hacc;
}

struct VarRowBuf_ {
    VARIANT val;
    ULONG_PTR len;
    DWORD status;
};

static bool ado_compare_variant(const VARIANT &row_v, const VARIANT &find_v, DWORD op, HRESULT *out_hr)
{
    *out_hr = S_OK;
    DWORD base_op = op & 0x0Fu; /* strip DBCOMPAREOPS_CASESENSITIVE (0x1000) / IGNORE */
    VARIANT coerced;
    tt_VariantInit(&coerced);
    HRESULT hr = tt_VariantChangeType(&coerced, const_cast<VARIANT *>(&find_v), 0, row_v.vt);
    if (hr < 0) {
        *out_hr = DISP_E_TYPEMISMATCH;
        return false;
    }
    bool match = false;
    if (row_v.vt == VT_I4) {
        if (base_op == 0 /* LT */) match = (row_v.lVal < coerced.lVal);
        else if (base_op == 1 /* LE */) match = (row_v.lVal <= coerced.lVal);
        else if (base_op == 2 /* EQ */) match = (row_v.lVal == coerced.lVal);
        else if (base_op == 3 /* GE */) match = (row_v.lVal >= coerced.lVal);
        else if (base_op == 4 /* GT */) match = (row_v.lVal > coerced.lVal);
        else if (base_op == 7 /* NE */) match = (row_v.lVal != coerced.lVal);
    } else if (row_v.vt == VT_BSTR) {
        std::u16string a, b;
        if (row_v.bstrVal) safe_read_wstr(row_v.bstrVal, &a, true);
        if (coerced.bstrVal) safe_read_wstr(coerced.bstrVal, &b, true);
        if (base_op == 2 /* EQ */) {
            match = ascii_ieq(a, b);
        } else if (base_op == 5 /* BEGINSWITH */) {
            if (b.size() <= a.size()) {
                match = ascii_ieq(a.substr(0, b.size()), b);
            }
        } else if (base_op == 7 /* NE */) {
            match = !ascii_ieq(a, b);
        }
    }
    tt_VariantClear(&coerced);
    return match;
}

/* Wraps an OLE DB provider rowset for ADORecordsetConstruction::get_Rowset, adding
 * IRowsetExactScroll / IRowsetFind emulation while delegating IColumnsInfo/IRowsetInfo directly. */
class ADORowsetWrapperObj final : public tt::Com<ADORowsetWrapperObj, IRowsetExactScroll_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<IUnknown> inner_;
    ULONG_PTR bm_acc_ = 0;
    bool cached_rows_valid_ = false;
    ULONG_PTR cached_rows_ = 0;
    bool probed_convert_ = false;
    std::unordered_map<ULONG_PTR, DBBINDING_> acc_bindings_;

    ULONG_PTR ensure_bm_acc()
    {
        pthread_mutex_lock(&mu_);
        ULONG_PTR a = bm_acc_;
        ComBox<IUnknown> in = inner_;
        pthread_mutex_unlock(&mu_);
        if (a || !in || !in->ptr) return a;
        a = oledb_create_bm_accessor(in->ptr);
        if (!a) return 0;
        ULONG_PTR drop = 0;
        pthread_mutex_lock(&mu_);
        if (!bm_acc_) bm_acc_ = a;
        else { drop = a; a = bm_acc_; }
        pthread_mutex_unlock(&mu_);
        if (drop && in && in->ptr) {
            tt::CallRefs refs;
            if (IAccessor_ *ia = qi_guest<IAccessor_>(in->ptr, IID_IAccessor_, {6})) {
                hold_com_safe(refs, ia);
                { tt::AppCall app; ia->ReleaseAccessor(drop, nullptr); }
            }
        }
        return a;
    }

    class FindTearOff final : public IRowsetFind_ {
        ADORowsetWrapperObj *w_;
    public:
        explicit FindTearOff(ADORowsetWrapperObj *w) : w_(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return w_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return w_->AddRef(); }
        ULONG WINAPI Release() override { return w_->Release(); }
        HRESULT WINAPI FindNextRow(ULONG_PTR ch, ULONG_PTR hacc, void *val, DWORD op, ULONG_PTR cbBm,
                                   const BYTE *bm, intptr_t off, intptr_t cRows, ULONG_PTR *obt, ULONG_PTR **hrows) override
        {
            if (hacc == 0) return DB_E_BADACCESSORHANDLE_;
            if (!obt || !tt_mem_writable(obt, sizeof(ULONG_PTR)) || !hrows || !tt_mem_writable(hrows, sizeof(ULONG_PTR *)))
                return E_INVALIDARG;
            tt::CallRefs refs;
            w_->AddRef();
            refs.hold(w_);
            if (w_->inner_ && w_->inner_->ptr) {
                if (IRowsetFind_ *rf = qi_guest<IRowsetFind_>(w_->inner_->ptr, IID_IRowsetFind_, {3})) {
                    hold_com_safe(refs, rf);
                    HRESULT hr;
                    { tt::AppCall app; hr = rf->FindNextRow(ch, hacc, val, op, cbBm, bm, off, cRows, obt, hrows); }
                    return hr;
                }
            }
            bool have_bind = false;
            DBBINDING_ bind{};
            pthread_mutex_lock(&w_->mu_);
            auto bit = w_->acc_bindings_.find(hacc);
            if (bit != w_->acc_bindings_.end()) { have_bind = true; bind = bit->second; }
            pthread_mutex_unlock(&w_->mu_);
            if (!have_bind) return DB_E_BADACCESSORHANDLE_;
            if (!val || !tt_mem_readable(val, sizeof(VARIANT))) return E_INVALIDARG;
            VARIANT find_v{};
            memcpy(&find_v, val, sizeof(VARIANT));

            IRowset_ *rs = w_->qi_rowset({3, 4, 5, 6});
            if (!rs) { *obt = 0; return DB_S_ENDOFROWSET_; }
            hold_com_safe(refs, rs);
            IRowsetLocate_ *loc = (cbBm > 0) ? w_->qi_locate({9}) : nullptr;
            hold_com_safe(refs, loc);
            ULONG_PTR bm_acc = (cbBm > 0) ? w_->ensure_bm_acc() : 0;

            struct FindLoopGuard {
                IRowset_ *rs;
                ULONG_PTR hrow;
                VarRowBuf_ vbuf;
            };
            auto *fg = new (std::nothrow) FindLoopGuard{ rs, 0, {} };
            if (!fg) return E_OUTOFMEMORY;
            tt_VariantInit(&fg->vbuf.val);
            refs.hold(fg, [](void *p) {
                auto *g = static_cast<FindLoopGuard *>(p);
                tt_VariantClear(&g->vbuf.val);
                if (g->hrow) {
                    ULONG_PTR hr_val = g->hrow;
                    tt::AppCall app;
                    g->rs->ReleaseRows(1, &hr_val, nullptr, nullptr, nullptr);
                }
                delete g;
            });

            int32_t cur_bm = 0;
            bool first_iter = true;
            intptr_t step = (cRows < 0) ? -1 : 1;
            HRESULT ret_hr = DB_S_ENDOFROWSET_;
            *obt = 0;
            for (int iter = 0; iter < 1024; iter++) {
                ULONG_PTR got = 0;
                ULONG_PTR hrow_slot = 0;
                ULONG_PTR *p_hrow = &hrow_slot;
                HRESULT fhr = E_FAIL;
                if (cbBm > 0 && loc) {
                    if (first_iter) {
                        { tt::AppCall app; fhr = loc->GetRowsAt(0, ch, cbBm, bm, off, step, &got, &p_hrow); }
                        first_iter = false;
                    } else {
                        { tt::AppCall app; fhr = loc->GetRowsAt(0, ch, sizeof(cur_bm), (const BYTE *)&cur_bm, step, step, &got, &p_hrow); }
                    }
                } else {
                    { tt::AppCall app; fhr = rs->GetNextRows(ch, first_iter ? off : 0, step, &got, &p_hrow); }
                    first_iter = false;
                }
                if (fhr < 0 || got == 0) {
                    ret_hr = (fhr < 0) ? fhr : DB_S_ENDOFROWSET_;
                    break;
                }
                ULONG_PTR cur_hr = p_hrow[0];
                fg->hrow = cur_hr;
                fg->vbuf = {};
                tt_VariantInit(&fg->vbuf.val);
                HRESULT ghr;
                { tt::AppCall app; ghr = rs->GetData(cur_hr, hacc, &fg->vbuf); }
                if (cbBm > 0 && bm_acc) {
                    BmRowBuf_ bbuf{};
                    { tt::AppCall app; rs->GetData(cur_hr, bm_acc, &bbuf); }
                    cur_bm = bbuf.val;
                }
                if (ghr < 0) {
                    tt_VariantClear(&fg->vbuf.val);
                    fg->hrow = 0;
                    { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); }
                    ret_hr = ghr;
                    break;
                }
                HRESULT cmp_hr = S_OK;
                bool matched = ado_compare_variant(fg->vbuf.val, find_v, op, &cmp_hr);
                tt_VariantClear(&fg->vbuf.val);
                if (cmp_hr < 0) {
                    fg->hrow = 0;
                    { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); }
                    ret_hr = cmp_hr;
                    break;
                }
                if (matched) {
                    if (*hrows && !tt_mem_writable(*hrows, sizeof(ULONG_PTR))) {
                        fg->hrow = 0;
                        { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); }
                        ret_hr = E_INVALIDARG;
                        break;
                    }
                    { tt::AppCall app; rs->AddRefRows(1, &cur_hr, nullptr, nullptr); }
                    { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); }
                    *obt = 1;
                    if (!*hrows) {
                        *hrows = (ULONG_PTR *)tt_CoTaskMemAlloc(sizeof(ULONG_PTR));
                        if (!*hrows) { fg->hrow = 0; { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); } ret_hr = E_OUTOFMEMORY; break; }
                    }
                    (*hrows)[0] = cur_hr;
                    fg->hrow = 0;
                    ret_hr = S_OK;
                    break;
                }
                fg->hrow = 0;
                { tt::AppCall app; rs->ReleaseRows(1, &cur_hr, nullptr, nullptr, nullptr); }
            }
            return ret_hr;
        }
    };

    class AccTearOff final : public IAccessor_ {
        ADORowsetWrapperObj *w_;
    public:
        explicit AccTearOff(ADORowsetWrapperObj *w) : w_(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return w_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return w_->AddRef(); }
        ULONG WINAPI Release() override { return w_->Release(); }
        HRESULT WINAPI AddRefAccessor(ULONG_PTR h, DWORD *rc) override
        {
            tt::CallRefs refs;
            IAccessor_ *a = (w_->inner_ && w_->inner_->ptr) ? qi_guest<IAccessor_>(w_->inner_->ptr, IID_IAccessor_, {3}) : nullptr;
            if (!a) return E_NOINTERFACE;
            hold_com_safe(refs, a);
            HRESULT hr; { tt::AppCall app; hr = a->AddRefAccessor(h, rc); } return hr;
        }
        HRESULT WINAPI CreateAccessor(DWORD fl, ULONG_PTR c, const DBBINDING_ b[], ULONG_PTR cb, ULONG_PTR *ph, DWORD st[]) override
        {
            if (ph && !tt_mem_writable(ph, sizeof(ULONG_PTR))) return E_INVALIDARG;
            if (c > 0) {
                size_t b_bytes = 0, st_bytes = 0;
                if (!b || !tt::checked_mul((size_t)c, sizeof(DBBINDING_), &b_bytes) || !tt_mem_readable(b, b_bytes))
                    return E_INVALIDARG;
                if (st && (!tt::checked_mul((size_t)c, sizeof(DWORD), &st_bytes) || !tt_mem_writable(st, st_bytes)))
                    return E_INVALIDARG;
            }
            tt::CallRefs refs;
            w_->AddRef();
            refs.hold(w_);
            IAccessor_ *a = (w_->inner_ && w_->inner_->ptr) ? qi_guest<IAccessor_>(w_->inner_->ptr, IID_IAccessor_, {4}) : nullptr;
            if (!a) return E_NOINTERFACE;
            hold_com_safe(refs, a);
            bool do_probe = false;
            pthread_mutex_lock(&w_->mu_);
            if (!w_->probed_convert_) { w_->probed_convert_ = true; do_probe = true; }
            pthread_mutex_unlock(&w_->mu_);
            if (do_probe) {
                if (IUnknown *ct = qi_guest<IUnknown>(w_->inner_->ptr, IID_IConvertType_))
                    tt::com_release_safe(ct);
            }
            /* Inner mock checks dwPart == (VALUE|STATUS|LENGTH) when native IRowsetFind is absent */
            DBBINDING_ adj{};
            const DBBINDING_ *use_b = b;
            if (c == 1 && b && b[0].iOrdinal >= 1 && b[0].wType == VT_VARIANT) {
                adj = b[0];
                adj.dwPart = 7 /* DBPART_VALUE | DBPART_LENGTH | DBPART_STATUS */;
                adj.obValue = offsetof(VarRowBuf_, val);
                adj.obLength = offsetof(VarRowBuf_, len);
                adj.obStatus = offsetof(VarRowBuf_, status);
                adj.cbMaxLen = sizeof(VARIANT);
                use_b = &adj;
            }
            HRESULT hr;
            { tt::AppCall app; hr = a->CreateAccessor(fl, c, use_b, cb, ph, st); }
            refs.undo(a);
            if (hr >= 0 && ph && c == 1 && use_b) {
                ULONG_PTR acc_h = 0;
                if (tt_mem_readable(ph, sizeof(acc_h))) memcpy(&acc_h, ph, sizeof(acc_h));
                if (acc_h) {
                    DBBINDING_ bind0 = use_b[0];
                    pthread_mutex_lock(&w_->mu_);
                    w_->acc_bindings_[acc_h] = bind0;
                    pthread_mutex_unlock(&w_->mu_);
                }
            }
            return hr;
        }
        HRESULT WINAPI GetBindings(ULONG_PTR h, DWORD *fl, ULONG_PTR *c, DBBINDING_ **b) override
        {
            tt::CallRefs refs;
            IAccessor_ *a = (w_->inner_ && w_->inner_->ptr) ? qi_guest<IAccessor_>(w_->inner_->ptr, IID_IAccessor_, {5}) : nullptr;
            if (!a) return E_NOINTERFACE;
            hold_com_safe(refs, a);
            HRESULT hr; { tt::AppCall app; hr = a->GetBindings(h, fl, c, b); } return hr;
        }
        HRESULT WINAPI ReleaseAccessor(ULONG_PTR h, DWORD *rc) override
        {
            tt::CallRefs refs;
            w_->AddRef();
            refs.hold(w_);
            IAccessor_ *a = (w_->inner_ && w_->inner_->ptr) ? qi_guest<IAccessor_>(w_->inner_->ptr, IID_IAccessor_, {6}) : nullptr;
            if (!a) return E_NOINTERFACE;
            hold_com_safe(refs, a);
            HRESULT hr; { tt::AppCall app; hr = a->ReleaseAccessor(h, rc); }
            refs.undo(a);
            pthread_mutex_lock(&w_->mu_);
            w_->acc_bindings_.erase(h);
            pthread_mutex_unlock(&w_->mu_);
            return hr;
        }
    };

    FindTearOff find_{ this };
    AccTearOff acc_{ this };

    IRowset_ *qi_rowset(std::initializer_list<size_t> slots) const
    {
        return (inner_ && inner_->ptr) ? qi_guest<IRowset_>(inner_->ptr, IID_IRowset_, slots) : nullptr;
    }
    IRowsetLocate_ *qi_locate(std::initializer_list<size_t> slots) const
    {
        return (inner_ && inner_->ptr) ? qi_guest<IRowsetLocate_>(inner_->ptr, IID_IRowsetLocate_, slots) : nullptr;
    }
public:
    explicit ADORowsetWrapperObj(IUnknown *inner)
    {
        if (inner && tt_probe_com_slots(inner, {})) {
            { tt::AppCall app; inner->AddRef(); }
            inner_ = adopt_com(inner);
        }
    }
    ~ADORowsetWrapperObj()
    {
        if (bm_acc_ && inner_ && inner_->ptr) {
            tt::CallRefs refs;
            if (IAccessor_ *ia = qi_guest<IAccessor_>(inner_->ptr, IID_IAccessor_, {6})) {
                hold_com_safe(refs, ia);
                { tt::AppCall app; ia->ReleaseAccessor(bm_acc_, nullptr); }
            }
            bm_acc_ = 0;
        }
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IRowset_ || *riid == IID_IRowsetLocate_ ||
            *riid == IID_IRowsetScroll_ || *riid == IID_IRowsetExactScroll_) {
            AddRef(); *out = static_cast<IRowsetExactScroll_ *>(this); return S_OK;
        }
        if (*riid == IID_IRowsetFind_) { AddRef(); *out = static_cast<IRowsetFind_ *>(&find_); return S_OK; }
        if (*riid == IID_IAccessor_) { AddRef(); *out = static_cast<IAccessor_ *>(&acc_); return S_OK; }
        if (inner_ && inner_->ptr && tt_probe_com_slots(inner_->ptr, {})) {
            tt::AppCall app;
            return inner_->ptr->QueryInterface(iid, out);
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI AddRefRows(ULONG_PTR c, const ULONG_PTR r[], DWORD rc[], DWORD st[]) override
    {
        tt::CallRefs refs;
        IRowset_ *p = qi_rowset({3}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->AddRefRows(c, r, rc, st); } return hr;
    }
    HRESULT WINAPI GetData(ULONG_PTR hRow, ULONG_PTR hAcc, void *d) override
    {
        tt::CallRefs refs;
        IRowset_ *p = qi_rowset({4}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->GetData(hRow, hAcc, d); } return hr;
    }
    HRESULT WINAPI GetNextRows(ULONG_PTR h, intptr_t off, intptr_t c, ULONG_PTR *obt, ULONG_PTR **hr_out) override
    {
        tt::CallRefs refs;
        IRowset_ *p = qi_rowset({5}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->GetNextRows(h, off, c, obt, hr_out); } return hr;
    }
    HRESULT WINAPI ReleaseRows(ULONG_PTR c, const ULONG_PTR r[], DWORD opt[], DWORD rc[], DWORD st[]) override
    {
        tt::CallRefs refs;
        IRowset_ *p = qi_rowset({6}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->ReleaseRows(c, r, opt, rc, st); } return hr;
    }
    HRESULT WINAPI RestartPosition(ULONG_PTR h) override
    {
        tt::CallRefs refs;
        IRowset_ *p = qi_rowset({7}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->RestartPosition(h); } return hr;
    }
    HRESULT WINAPI Compare(ULONG_PTR h, ULONG_PTR cb1, const BYTE *b1, ULONG_PTR cb2, const BYTE *b2, DWORD *cmp) override
    {
        tt::CallRefs refs;
        IRowsetLocate_ *p = qi_locate({8}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->Compare(h, cb1, b1, cb2, b2, cmp); } return hr;
    }
    HRESULT WINAPI GetRowsAt(ULONG_PTR h1, ULONG_PTR h2, ULONG_PTR cb, const BYTE *bm, intptr_t off, intptr_t c,
                             ULONG_PTR *obt, ULONG_PTR **hr_out) override
    {
        tt::CallRefs refs;
        IRowsetLocate_ *p = qi_locate({9}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->GetRowsAt(h1, h2, cb, bm, off, c, obt, hr_out); } return hr;
    }
    HRESULT WINAPI GetRowsByBookmark(ULONG_PTR h, ULONG_PTR c, const ULONG_PTR cb[], const BYTE *bm[],
                                     ULONG_PTR hr_out[], DWORD st[]) override
    {
        tt::CallRefs refs;
        IRowsetLocate_ *p = qi_locate({10}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->GetRowsByBookmark(h, c, cb, bm, hr_out, st); } return hr;
    }
    HRESULT WINAPI Hash(ULONG_PTR h, ULONG_PTR c, const ULONG_PTR cb[], const BYTE *bm[], ULONG_PTR hv[], DWORD st[]) override
    {
        tt::CallRefs refs;
        IRowsetLocate_ *p = qi_locate({11}); if (!p) return E_NOINTERFACE;
        hold_com_safe(refs, p);
        HRESULT hr; { tt::AppCall app; hr = p->Hash(h, c, cb, bm, hv, st); } return hr;
    }
    HRESULT WINAPI GetApproximatePosition(ULONG_PTR h, ULONG_PTR cb, const BYTE *bm, ULONG_PTR *pos, ULONG_PTR *rows) override
    {
        return GetExactPosition(h, cb, bm, pos, rows);
    }
    HRESULT WINAPI GetRowsAtRatio(ULONG_PTR h1, ULONG_PTR h2, ULONG_PTR num, ULONG_PTR den, intptr_t c,
                                  ULONG_PTR *obt, ULONG_PTR **hr_out) override
    {
        if (inner_ && inner_->ptr) {
            tt::CallRefs refs;
            if (IRowsetScroll_ *p = qi_guest<IRowsetScroll_>(inner_->ptr, IID_IRowsetScroll_, {13})) {
                hold_com_safe(refs, p);
                HRESULT hr; { tt::AppCall app; hr = p->GetRowsAtRatio(h1, h2, num, den, c, obt, hr_out); } return hr;
            }
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetExactPosition(ULONG_PTR ch, ULONG_PTR cbBm, const BYTE *bm, ULONG_PTR *pos, ULONG_PTR *rows) override
    {
        if (pos && !tt_mem_writable(pos, sizeof(ULONG_PTR))) return E_POINTER;
        if (rows && !tt_mem_writable(rows, sizeof(ULONG_PTR))) return E_POINTER;
        if (cbBm != 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        bool valid = cached_rows_valid_;
        ULONG_PTR cached = cached_rows_;
        pthread_mutex_unlock(&mu_);
        if (valid) {
            if (pos) *pos = 0;
            if (rows) *rows = cached;
            return S_OK;
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IRowsetLocate_ *loc = qi_locate({4, 6, 9});
        if (!loc) {
            if (pos) *pos = 0;
            if (rows) *rows = 0;
            return S_OK;
        }
        hold_com_safe(refs, loc);
        struct PosRowGuard {
            IRowsetLocate_ *loc;
            ULONG_PTR hrow;
        };
        auto *pg = new (std::nothrow) PosRowGuard{ loc, 0 };
        if (!pg) return E_OUTOFMEMORY;
        refs.hold(pg, [](void *p) {
            auto *g = static_cast<PosRowGuard *>(p);
            if (g->hrow) {
                ULONG_PTR hr_v = g->hrow;
                g->hrow = 0;
                tt::AppCall app;
                g->loc->ReleaseRows(1, &hr_v, nullptr, nullptr, nullptr);
            }
            delete g;
        });
        ULONG_PTR bm_acc = ensure_bm_acc();
        BYTE first_bm = 1 /* DBBMK_FIRST */;
        int32_t cur_bm = 0;
        ULONG_PTR total = 0;
        for (int iter = 0; iter < 1024; iter++) {
            ULONG_PTR got = 0;
            ULONG_PTR hrow_slot = 0;
            ULONG_PTR *rgh = &hrow_slot;
            HRESULT hr;
            {
                tt::AppCall app;
                hr = (iter == 0)
                    ? loc->GetRowsAt(0, ch, 1, &first_bm, 0, 1, &got, &rgh)
                    : loc->GetRowsAt(0, ch, sizeof(cur_bm), (const BYTE *)&cur_bm, 1, 1, &got, &rgh);
            }
            if (hr < 0 || got == 0) break;
            if (!rgh || !tt_mem_readable(rgh, sizeof(ULONG_PTR))) break;
            ULONG_PTR cur_hrow = rgh[0];
            pg->hrow = cur_hrow;
            total += got;
            if (bm_acc) {
                BmRowBuf_ bbuf{};
                { tt::AppCall app; loc->GetData(cur_hrow, bm_acc, &bbuf); }
                cur_bm = bbuf.val;
            }
            pg->hrow = 0;
            { tt::AppCall app; loc->ReleaseRows(got, rgh, nullptr, nullptr, nullptr); }
            if (!bm_acc) break;
        }
        pthread_mutex_lock(&mu_);
        cached_rows_valid_ = true;
        cached_rows_ = total;
        pthread_mutex_unlock(&mu_);
        if (pos) *pos = 0;
        if (rows) *rows = total;
        return S_OK;
    }
};

static bool ado_parse_criteria(const std::u16string &crit, std::u16string *col_out, DWORD *op_out, std::u16string *val_out)
{
    auto is_ws = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n'; };
    size_t i = 0, n = crit.size();
    while (i < n && is_ws(crit[i])) i++;
    if (i >= n) return false;
    std::u16string col;
    if (crit[i] == u'[') {
        i++;
        size_t start = i;
        while (i < n && crit[i] != u']') i++;
        if (i >= n || i == start) return false;
        col = crit.substr(start, i - start);
        i++;
    } else {
        size_t start = i;
        while (i < n && !is_ws(crit[i]) && crit[i] != u'=' && crit[i] != u'<' && crit[i] != u'>') i++;
        if (i == start) return false;
        col = crit.substr(start, i - start);
    }
    while (i < n && is_ws(crit[i])) i++;
    if (i >= n) return false;

    DWORD op = 0;
    if (crit[i] == u'=') { op = 2 /* DBCOMPAREOPS_EQ */; i++; }
    else if (crit[i] == u'<') {
        if (i + 1 < n && crit[i + 1] == u'>') { op = 7 /* DBCOMPAREOPS_NE */; i += 2; }
        else if (i + 1 < n && crit[i + 1] == u'=') { op = 1 /* DBCOMPAREOPS_LE */; i += 2; }
        else { op = 0 /* DBCOMPAREOPS_LT */; i++; }
    } else if (crit[i] == u'>') {
        if (i + 1 < n && crit[i + 1] == u'=') { op = 3 /* DBCOMPAREOPS_GE */; i += 2; }
        else { op = 4 /* DBCOMPAREOPS_GT */; i++; }
    } else if (i + 4 <= n && ascii_ieq_cstr(crit.substr(i, 4), "LIKE") && (i + 4 == n || is_ws(crit[i + 4]))) {
        op = 2 /* DBCOMPAREOPS_EQ (exact unless wildcard) */;
        i += 4;
    } else {
        return false;
    }

    while (i < n && is_ws(crit[i])) i++;
    if (i >= n) return false;

    std::u16string val;
    if (crit[i] == u'\'') {
        i++;
        bool closed = false;
        while (i < n) {
            if (crit[i] == u'\'') {
                if (i + 1 < n && crit[i + 1] == u'\'') { val.push_back(u'\''); i += 2; continue; }
                i++; closed = true; break;
            }
            val.push_back(crit[i++]);
        }
        if (!closed) return false;
    } else if (crit[i] == u'#') {
        i++;
        size_t start = i;
        while (i < n && crit[i] != u'#') i++;
        if (i >= n) return false;
        val = crit.substr(start, i - start);
        i++;
    } else {
        size_t start = i;
        while (i < n && !is_ws(crit[i])) i++;
        val = crit.substr(start, i - start);
    }
    while (i < n && is_ws(crit[i])) i++;
    if (i < n) return false; /* trailing unexpected tokens */

    *col_out = std::move(col);
    *op_out = op;
    *val_out = std::move(val);
    return true;
}

class ADORecordsetObj final : public _Recordset_ {
    LONG refs_ = 1;
    class ConstructionTearOff final : public ADORecordsetConstruction_ {
        ADORecordsetObj *owner_;
    public:
        explicit ConstructionTearOff(ADORecordsetObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
        HRESULT WINAPI get_Rowset(IUnknown **row_set) override
        {
            if (!row_set || !tt_mem_writable(row_set, sizeof(IUnknown *))) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            ComBox<IUnknown> rs = owner_->wrapped_rowset_;
            pthread_mutex_unlock(&owner_->mu_);
            if (rs && rs->ptr) rs->ptr->AddRef();
            *row_set = rs ? rs->ptr : nullptr;
            return S_OK;
        }
        HRESULT WINAPI put_Rowset(IUnknown *row_set) override
        {
            if (row_set && !tt_probe_com_slots(row_set, {})) return E_INVALIDARG;
            return owner_->attach_rowset(row_set, true);
        }
        HRESULT WINAPI get_Chapter(ADO_LONGPTR_ *ch) override
        {
            if (!ch || !tt_mem_writable(ch, sizeof(ADO_LONGPTR_))) return E_POINTER;
            *ch = tt::locked_copy(owner_->mu_, owner_->chapter_);
            return S_OK;
        }
        HRESULT WINAPI put_Chapter(ADO_LONGPTR_ ch) override
        {
            pthread_mutex_lock(&owner_->mu_); owner_->chapter_ = ch; pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_RowPosition(IUnknown **rp) override
        {
            if (!rp || !tt_mem_writable(rp, sizeof(IUnknown *))) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_); ComBox<IUnknown> b = owner_->row_pos_; pthread_mutex_unlock(&owner_->mu_);
            if (b && b->ptr) tt::com_addref_safe(b->ptr);
            *rp = b ? b->ptr : nullptr;
            return S_OK;
        }
        HRESULT WINAPI put_RowPosition(IUnknown *rp) override
        {
            if (rp && !tt_probe_com_slots(rp, {})) return E_INVALIDARG;
            if (rp) { tt::AppCall app; rp->AddRef(); }
            ComBox<IUnknown> nb = adopt_com(rp), old;
            pthread_mutex_lock(&owner_->mu_); old = std::move(owner_->row_pos_); owner_->row_pos_ = std::move(nb); pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
    };

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG state_ = 0; /* adStateClosed */
    LONG cache_size_ = 1;
    LONG cursor_type_ = 0;
    LONG lock_type_ = 1;
    LONG cursor_loc_ = 2; /* adUseServer */
    LONG page_size_ = 10;
    LONG marshal_opts_ = 0;
    ADO_LONGPTR_ max_records_ = 0;
    ADO_LONGPTR_ chapter_ = 0;
    ADO_LONGPTR_ row_count_ = 0;
    ADO_LONGPTR_ row_pos_idx_ = -1;
    LONG edit_mode_ = 0;
    VARIANT_BOOL stay_in_sync_ = VARIANT_TRUE;
    std::u16string sort_;
    std::u16string data_member_;
    std::u16string index_;
    VarBox source_;
    VarBox filter_;
    VarBox active_conn_;
    ComBox<IUnknown> data_src_;
    ComBox<IUnknown> wrapped_rowset_;
    ComBox<IUnknown> raw_rowset_;
    ComBox<IUnknown> row_pos_;
    ComBox<ADOFieldsObj> fields_;
    /* In-memory per-row storage (for disconnected/client Recordsets without an OLE DB rowset) */
    std::vector<std::vector<VarBox>> mem_rows_;
    /* Live OLE DB rowset state */
    bool exact_scroll_ = false;
    bool has_native_find_ = false;
    bool columns_loaded_ = false;
    DWORD supports_mask_ = 0;
    ULONG_PTR bm_acc_ = 0;
    std::unordered_map<ULONG_PTR, ULONG_PTR> read_accs_;
    std::unordered_map<ULONG_PTR, ULONG_PTR> write_accs_;
    ULONG_PTR seek_acc_ = 0;
    ULONG_PTR cur_hrow_ = 0;
    int32_t cur_bm_ = 0;
    bool has_cur_row_ = false;
    bool cur_bof_ = false;
    bool cur_eof_ = false;
    bool row_fetched_once_ = false;
    ULONG_PTR filter_chapter_ = 0;
    ConstructionTearOff constr_{ this };
    SimpleSupportErrorInfoTearOff<ADORecordsetObj> sei_{ this };

    static void release_one_accessor(IUnknown *raw, ULONG_PTR hacc)
    {
        if (!raw || !hacc) return;
        tt::CallRefs refs;
        if (IAccessor_ *acc = qi_guest<IAccessor_>(raw, IID_IAccessor_, {6})) {
            hold_com_safe(refs, acc);
            { tt::AppCall app; acc->ReleaseAccessor(hacc, nullptr); }
        }
    }

    static void release_old_row_with_addref(IRowset_ *rs, ULONG_PTR hrow)
    {
        if (!rs || !hrow || !tt_probe_com_slots(rs, {3, 6})) return;
        tt::AppCall app;
        rs->AddRefRows(1, &hrow, nullptr, nullptr);
        rs->ReleaseRows(1, &hrow, nullptr, nullptr, nullptr);
        rs->ReleaseRows(1, &hrow, nullptr, nullptr, nullptr);
    }

    struct RawHrowHold {
        IUnknown *raw;
        ULONG_PTR hrow;
    };
    static RawHrowHold *hold_raw_hrow(tt::CallRefs &refs, IUnknown *raw, ULONG_PTR hrow)
    {
        if (!raw || !hrow) return nullptr;
        auto *h = new (std::nothrow) RawHrowHold{ raw, hrow };
        if (!h) return nullptr;
        refs.hold(h, [](void *p) {
            auto *hh = static_cast<RawHrowHold *>(p);
            if (hh->hrow && hh->raw) {
                if (IRowset_ *rs = qi_guest<IRowset_>(hh->raw, IID_IRowset_, {6})) {
                    tt::CallRefs r2;
                    hold_com_safe(r2, rs);
                    ULONG_PTR hr_v = hh->hrow;
                    tt::AppCall app;
                    rs->ReleaseRows(1, &hr_v, nullptr, nullptr, nullptr);
                }
            }
            delete hh;
        });
        return h;
    }

    struct AccRefHold {
        IAccessor_ *ia;
        ULONG_PTR hacc;
        int refs_to_drop;
    };
    static AccRefHold *hold_acc_refs(tt::CallRefs &refs, IAccessor_ *ia, ULONG_PTR hacc, int n)
    {
        if (!ia || !hacc || n <= 0) return nullptr;
        auto *a = new (std::nothrow) AccRefHold{ ia, hacc, n };
        if (!a) return nullptr;
        refs.hold(a, [](void *p) {
            auto *aa = static_cast<AccRefHold *>(p);
            DWORD rc = 0;
            for (int i = 0; i < aa->refs_to_drop; i++) {
                tt::AppCall app;
                aa->ia->ReleaseAccessor(aa->hacc, &rc);
            }
            delete aa;
        });
        return a;
    }

    void cleanup_rowset_out_of_lock(ComBox<IUnknown> &raw, ULONG_PTR hrow, bool had_hrow,
                                    ULONG_PTR ch, ULONG_PTR bm_acc,
                                    std::unordered_map<ULONG_PTR, ULONG_PTR> &raccs,
                                    std::unordered_map<ULONG_PTR, ULONG_PTR> &waccs,
                                    ULONG_PTR seek_acc)
    {
        if (!raw || !raw->ptr) return;
        tt::CallRefs refs;
        if (had_hrow && hrow) {
            if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {6})) {
                hold_com_safe(refs, rs);
                { tt::AppCall app; rs->ReleaseRows(1, &hrow, nullptr, nullptr, nullptr); }
                refs.undo(rs);
            }
        }
        if (bm_acc) release_one_accessor(raw->ptr, bm_acc);
        for (auto &kv : raccs) release_one_accessor(raw->ptr, kv.second);
        for (auto &kv : waccs) release_one_accessor(raw->ptr, kv.second);
        if (seek_acc) release_one_accessor(raw->ptr, seek_acc);
        if (ch) {
            if (IChapteredRowset_ *cr = qi_guest<IChapteredRowset_>(raw->ptr, IID_IChapteredRowset_, {4})) {
                hold_com_safe(refs, cr);
                { tt::AppCall app; cr->ReleaseChapter(ch, nullptr); }
                refs.undo(cr);
            }
        }
    }

    ADOFieldsObj *ensure_fields()
    {
        pthread_mutex_lock(&mu_);
        ComBox<ADOFieldsObj> cur = fields_;
        pthread_mutex_unlock(&mu_);
        if (cur && cur->ptr) { cur->ptr->AddRef(); return cur->ptr; }
        auto *nf = new (std::nothrow) ADOFieldsObj(this);
        if (!nf) return nullptr;
        ComBox<ADOFieldsObj> box = adopt_com(nf);
        pthread_mutex_lock(&mu_);
        if (!fields_) fields_ = box;
        cur = fields_;
        pthread_mutex_unlock(&mu_);
        if (cur && cur->ptr) { cur->ptr->AddRef(); return cur->ptr; }
        return nullptr;
    }

    void load_columns_from_raw(IUnknown *raw)
    {
        if (!raw) return;
        tt::CallRefs refs;
        if (IColumnsInfo_ *ci = qi_guest<IColumnsInfo_>(raw, IID_IColumnsInfo_, {3})) {
            hold_com_safe(refs, ci);
            ULONG_PTR ncols = 0;
            DBCOLUMNINFO_ *cinfo = nullptr;
            WCHAR *sbuf = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = ci->GetColumnInfo(&ncols, &cinfo, &sbuf); }
            if (chr == S_OK && cinfo) {
                if (ADOFieldsObj *f = ensure_fields()) {
                    f->replace_from_columns(cinfo, ncols, this);
                    f->Release();
                }
                tt_CoTaskMemFree(cinfo);
                if (sbuf) tt_CoTaskMemFree(sbuf);
            }
        }
    }

    bool read_row_bm(IUnknown *raw, ULONG_PTR hrow, ULONG_PTR bm_acc, int32_t *out_bm)
    {
        if (!raw || !hrow || !bm_acc) return false;
        tt::CallRefs refs;
        IRowset_ *rs = qi_guest<IRowset_>(raw, IID_IRowset_, {4});
        if (!rs) return false;
        hold_com_safe(refs, rs);
        BmRowBuf_ bbuf{};
        HRESULT hr;
        { tt::AppCall app; hr = rs->GetData(hrow, bm_acc, &bbuf); }
        if (hr < 0) return false;
        *out_bm = bbuf.val;
        return true;
    }

    ULONG_PTR get_or_create_read_acc(IUnknown *raw, ULONG_PTR ord, bool native_find)
    {
        pthread_mutex_lock(&mu_);
        auto it = read_accs_.find(ord);
        if (it != read_accs_.end()) {
            ULONG_PTR h = it->second;
            pthread_mutex_unlock(&mu_);
            return h;
        }
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        IAccessor_ *ia = qi_guest<IAccessor_>(raw, IID_IAccessor_, {4});
        if (!ia) return 0;
        hold_com_safe(refs, ia);
        DBBINDING_ b{};
        b.iOrdinal = ord;
        b.obValue = offsetof(VarRowBuf_, val);
        b.obLength = offsetof(VarRowBuf_, len);
        b.obStatus = offsetof(VarRowBuf_, status);
        b.dwPart = (ord == 1 && native_find) ? 5u /* VALUE | STATUS */ : 7u /* VALUE | LENGTH | STATUS */;
        b.dwMemOwner = 0 /* CLIENTOWNED */;
        b.cbMaxLen = sizeof(VARIANT);
        b.wType = VT_VARIANT;
        ULONG_PTR hacc = 0;
        HRESULT hr;
        { tt::AppCall app; hr = ia->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 1, &b, 0, &hacc, nullptr); }
        refs.undo(ia);
        if (hr < 0 || !hacc) return 0;
        ULONG_PTR drop = 0;
        pthread_mutex_lock(&mu_);
        auto ex = read_accs_.find(ord);
        if (ex == read_accs_.end()) read_accs_[ord] = hacc;
        else { drop = hacc; hacc = ex->second; }
        pthread_mutex_unlock(&mu_);
        if (drop) release_one_accessor(raw, drop);
        return hacc;
    }

    ULONG_PTR get_or_create_write_acc(IUnknown *raw, ULONG_PTR ord)
    {
        pthread_mutex_lock(&mu_);
        auto it = write_accs_.find(ord);
        if (it != write_accs_.end()) {
            ULONG_PTR h = it->second;
            pthread_mutex_unlock(&mu_);
            return h;
        }
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        IAccessor_ *ia = qi_guest<IAccessor_>(raw, IID_IAccessor_, {4});
        if (!ia) return 0;
        hold_com_safe(refs, ia);
        DBBINDING_ b{};
        b.iOrdinal = ord;
        b.obValue = 0;
        b.dwPart = 1u /* DBPART_VALUE */;
        b.dwMemOwner = 0 /* CLIENTOWNED */;
        b.cbMaxLen = sizeof(VARIANT);
        b.wType = VT_VARIANT;
        ULONG_PTR hacc = 0;
        HRESULT hr;
        { tt::AppCall app; hr = ia->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 1, &b, 0, &hacc, nullptr); }
        refs.undo(ia);
        if (hr < 0 || !hacc) return 0;
        ULONG_PTR drop = 0;
        pthread_mutex_lock(&mu_);
        auto ex = write_accs_.find(ord);
        if (ex == write_accs_.end()) write_accs_[ord] = hacc;
        else { drop = hacc; hacc = ex->second; }
        pthread_mutex_unlock(&mu_);
        if (drop) release_one_accessor(raw, drop);
        return hacc;
    }

    /* Ensure initial row is fetched when lazily accessing a raw OLE DB rowset. */
    HRESULT ensure_current_row(ComBox<IUnknown> &raw_out, ULONG_PTR *hrow_out, bool *exact_out, bool *nfind_out)
    {
        pthread_mutex_lock(&mu_);
        ComBox<IUnknown> raw = raw_rowset_;
        bool fetched = row_fetched_once_;
        bool has_row = has_cur_row_;
        ULONG_PTR hrow = cur_hrow_;
        bool exact = exact_scroll_;
        bool nfind = has_native_find_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);
        if (!raw || !raw->ptr) return E_FAIL;
        if (!fetched) {
            tt::CallRefs refs;
            ULONG_PTR got = 0;
            ULONG_PTR hslot = 0;
            ULONG_PTR *ph = &hslot;
            HRESULT hr = E_FAIL;
            if (exact) {
                if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                    hold_com_safe(refs, loc);
                    BYTE first_bm = 1 /* DBBMK_FIRST */;
                    { tt::AppCall app; hr = loc->GetRowsAt(0, ch, 1, &first_bm, 0, 1, &got, &ph); }
                }
            } else {
                if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {5})) {
                    hold_com_safe(refs, rs);
                    { tt::AppCall app; hr = rs->GetNextRows(ch, 0, 1, &got, &ph); }
                }
            }
            pthread_mutex_lock(&mu_);
            row_fetched_once_ = true;
            if (hr >= 0 && got > 0) {
                cur_hrow_ = ph[0];
                has_cur_row_ = true;
                cur_bof_ = false;
                cur_eof_ = false;
                hrow = cur_hrow_;
                has_row = true;
            } else {
                cur_hrow_ = 0;
                has_cur_row_ = false;
                cur_bof_ = true;
                cur_eof_ = true;
                has_row = false;
            }
            pthread_mutex_unlock(&mu_);
        }
        raw_out = std::move(raw);
        if (hrow_out) *hrow_out = hrow;
        if (exact_out) *exact_out = exact;
        if (nfind_out) *nfind_out = nfind;
        return has_row ? S_OK : AD_ERR_NOCURRENTREC_;
    }

    HRESULT attach_rowset(IUnknown *raw, bool from_put_rowset)
    {
        ComBox<IUnknown> new_raw, new_wrap;
        ULONG_PTR new_bm_acc = 0;
        DWORD sup_mask = 0;
        bool is_exact = false;
        bool has_nfind = false;
        bool loaded_cols = false;
        if (raw) {
            if (!tt_probe_com_slots(raw, {})) return E_INVALIDARG;
            { tt::AppCall app; raw->AddRef(); }
            new_raw = adopt_com(raw);
            auto *wrap = new (std::nothrow) ADORowsetWrapperObj(raw);
            if (!wrap) return E_OUTOFMEMORY;
            new_wrap = adopt_com(static_cast<IUnknown *>(wrap));

            if (IUnknown *es = qi_guest<IUnknown>(raw, IID_IRowsetExactScroll_)) {
                is_exact = true;
                tt::com_release_safe(es);
            }
            if (IUnknown *rf = qi_guest<IUnknown>(raw, IID_IRowsetFind_)) {
                has_nfind = true;
                tt::com_release_safe(rf);
            }

            /* Query the exact OLE DB rowset property sets like msado15. */
            if (IRowsetInfo_ *ri = qi_guest<IRowsetInfo_>(raw, IID_IRowsetInfo_, {3})) {
                tt::CallRefs refs;
                hold_com_safe(refs, ri);
                static DWORD kRowsetPropIds[17] = {
                    0x0058 /* OTHERUPDATEDELETE */, 0x0057 /* OTHERINSERT */, 0x0013 /* CANHOLDROWS */,
                    0x0015 /* CANSCROLLBACKWARDS */, 0x0075 /* UPDATABILITY */, 0x0082 /* IRowsetLocate */,
                    0x0085 /* IRowsetScroll */, 0x0086 /* IRowsetUpdate */, 0x0084 /* IRowsetResynch */,
                    0x007c /* IConnectionPointContainer */, 0x000f /* BOOKMARKSKIPPED */, 0x00cc /* IRowsetFind */,
                    0x00f9 /* IRowsetRefresh */, 0x00ec /* LOCKMODE */, 0x009f /* IRowsetIndex */,
                    0x0117 /* IRowsetCurrentIndex */, 0x0066 /* REMOVEDELETED */
                };
                static DWORD kProvPropIds[1] = { 7 /* KAGPROP_CONCURRENCY */ };
                DBPROPIDSET_ idsets[2] = {};
                idsets[0].rgPropertyIDs = kRowsetPropIds;
                idsets[0].cPropertyIDs = 17;
                idsets[0].guidPropertySet = DBPROPSET_ROWSET_;
                idsets[1].rgPropertyIDs = kProvPropIds;
                idsets[1].cPropertyIDs = 1;
                idsets[1].guidPropertySet = DBPROPSET_PROVIDERROWSET_;
                ULONG nsets = 0;
                DBPROPSET_ *sets = nullptr;
                HRESULT phr;
                { tt::AppCall app; phr = ri->GetProperties(2, idsets, &nsets, &sets); }
                if (phr >= 0 && sets) {
                    for (ULONG i = 0; i < nsets; i++) {
                        if (!sets[i].rgProperties) continue;
                        if (sets[i].guidPropertySet == DBPROPSET_ROWSET_) {
                            for (ULONG j = 0; j < sets[i].cProperties; j++) {
                                const DBPROP_ &pr = sets[i].rgProperties[j];
                                if (pr.dwStatus == 0) {
                                    bool btrue = (pr.vValue.vt == VT_BOOL && pr.vValue.boolVal != 0);
                                    switch (pr.dwPropertyID) {
                                    case 0x0013: if (btrue) sup_mask |= 0x00000100u /* adHoldRecords */; break;
                                    case 0x0015: if (btrue) sup_mask |= 0x00000200u /* adMovePrevious */; break;
                                    case 0x0075:
                                        if (pr.vValue.vt == VT_I4) {
                                            if (pr.vValue.lVal & 4) sup_mask |= 0x01000400u /* adAddNew */;
                                            if (pr.vValue.lVal & 2) sup_mask |= 0x01000800u /* adDelete */;
                                            if (pr.vValue.lVal & 1) sup_mask |= 0x01008000u /* adUpdate */;
                                        }
                                        break;
                                    case 0x0082: if (btrue) sup_mask |= 0x00002000u /* adBookmark */; break;
                                    case 0x0085: if (btrue) sup_mask |= 0x00004000u /* adApproxPosition */; break;
                                    case 0x0086: if (btrue) sup_mask |= 0x00010000u /* adUpdateBatch */; break;
                                    case 0x0084: if (btrue) sup_mask |= 0x00020000u /* adResync */; break;
                                    case 0x007c: if (btrue) sup_mask |= 0x00040000u /* adNotify */; break;
                                    case 0x00cc: if (btrue) sup_mask |= 0x00080000u /* adFind */; break;
                                    case 0x009f: if (btrue) sup_mask |= 0x00400000u /* adSeek */; break;
                                    case 0x0117: if (btrue) sup_mask |= 0x00800000u /* adIndex */; break;
                                    default: break;
                                    }
                                }
                                tt_VariantClear(&sets[i].rgProperties[j].vValue);
                            }
                        } else {
                            for (ULONG j = 0; j < sets[i].cProperties; j++)
                                tt_VariantClear(&sets[i].rgProperties[j].vValue);
                        }
                        tt_CoTaskMemFree(sets[i].rgProperties);
                    }
                    tt_CoTaskMemFree(sets);
                }
            }

            if (from_put_rowset) {
                if (IUnknown *async_st = qi_guest<IUnknown>(raw, IID_IDBAsynchStatus_))
                    tt::com_release_safe(async_st);
            }

            /* Eagerly query columns & bookmark accessor for exact-scroll or OpenRowset; on put_Rowset
             * leave columns_loaded_ false so the Fields collection performs its own GetColumnInfo. */
            if (is_exact || !from_put_rowset) {
                load_columns_from_raw(raw);
                loaded_cols = !from_put_rowset;
                new_bm_acc = oledb_create_bm_accessor(raw);
            }
        }
        ComBox<IUnknown> old_raw, old_wrap;
        ULONG_PTR old_hrow = 0, old_ch = 0, old_bm = 0, old_seek = 0;
        bool old_had_hrow = false;
        std::unordered_map<ULONG_PTR, ULONG_PTR> old_r, old_w;
        pthread_mutex_lock(&mu_);
        old_raw = std::move(raw_rowset_);
        old_wrap = std::move(wrapped_rowset_);
        old_hrow = cur_hrow_; old_had_hrow = has_cur_row_;
        old_ch = filter_chapter_;
        old_bm = bm_acc_;
        old_r.swap(read_accs_);
        old_w.swap(write_accs_);
        old_seek = seek_acc_; seek_acc_ = 0;
        raw_rowset_ = std::move(new_raw);
        wrapped_rowset_ = std::move(new_wrap);
        bm_acc_ = new_bm_acc;
        exact_scroll_ = is_exact;
        has_native_find_ = has_nfind;
        columns_loaded_ = loaded_cols;
        supports_mask_ = sup_mask;
        cur_hrow_ = 0;
        cur_bm_ = 0;
        has_cur_row_ = false;
        cur_bof_ = false;
        cur_eof_ = false;
        row_fetched_once_ = false;
        filter_chapter_ = 0;
        if (raw) {
            state_ = 1; /* adStateOpen */
            if (from_put_rowset) lock_type_ = 4; /* adLockBatchOptimistic */
        }
        pthread_mutex_unlock(&mu_);
        cleanup_rowset_out_of_lock(old_raw, old_hrow, old_had_hrow, old_ch, old_bm, old_r, old_w, old_seek);
        return S_OK;
    }
    P4PersistStreamTearOff<ADORecordsetObj, &CLSID_ADORecordset_> persist_stm_{ this };
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs_, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ~ADORecordsetObj()
    {
        if (fields_ && fields_->ptr) fields_->ptr->detach_owner();
        cleanup_rowset_out_of_lock(raw_rowset_, cur_hrow_, has_cur_row_, filter_chapter_, bm_acc_,
                                   read_accs_, write_accs_, seek_acc_);
        bm_acc_ = 0;
        seek_acc_ = 0;
        has_cur_row_ = false;
        filter_chapter_ = 0;
        pthread_mutex_destroy(&mu_);
    }

    void ensure_columns_loaded()
    {
        pthread_mutex_lock(&mu_);
        if (columns_loaded_ || !raw_rowset_ || !raw_rowset_->ptr) {
            pthread_mutex_unlock(&mu_);
            return;
        }
        columns_loaded_ = true;
        ComBox<IUnknown> raw = raw_rowset_;
        pthread_mutex_unlock(&mu_);
        load_columns_from_raw(raw->ptr);
    }

    HRESULT field_get_value(ADOFieldObj *f, VARIANT *v)
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(v);
        pthread_mutex_lock(&mu_);
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        LONG st = state_;
        ADO_LONGPTR_ pos = row_pos_idx_;
        size_t fidx = f->field_index();
        VarBox cell;
        if (!has_raw && st != 0 && pos >= 0 && (size_t)pos < mem_rows_.size() && fidx < mem_rows_[(size_t)pos].size())
            cell = mem_rows_[(size_t)pos][fidx];
        pthread_mutex_unlock(&mu_);

        if (!has_raw) {
            if (st == 0) return AD_ERR_OBJECTCLOSED_;
            if (pos < 0 || (size_t)pos >= mem_rows_.size()) return AD_ERR_NOCURRENTREC_;
            return cell ? tt_VariantCopy(v, &cell->v) : S_OK;
        }

        ComBox<IUnknown> raw;
        ULONG_PTR hrow = 0;
        bool exact = false, nfind = false;
        HRESULT hr = ensure_current_row(raw, &hrow, &exact, &nfind);
        if (hr < 0) return hr;
        ULONG_PTR ord = f->col_ordinal();
        ULONG_PTR acc = get_or_create_read_acc(raw->ptr, ord, nfind);
        if (!acc) return E_FAIL;
        tt::CallRefs refs;
        IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {4});
        if (!rs) return E_NOINTERFACE;
        hold_com_safe(refs, rs);
        VarRowBuf_ vbuf{};
        tt_VariantInit(&vbuf.val);
        { tt::AppCall app; hr = rs->GetData(hrow, acc, &vbuf); }
        refs.undo(rs);
        if (hr >= 0) *v = vbuf.val;
        else tt_VariantClear(&vbuf.val);
        return hr;
    }

    HRESULT field_put_value(ADOFieldObj *f, VARIANT v)
    {
        pthread_mutex_lock(&mu_);
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        LONG st = state_;
        ADO_LONGPTR_ pos = row_pos_idx_;
        size_t fidx = f->field_index();
        pthread_mutex_unlock(&mu_);

        if (!has_raw) {
            if (st == 0) return AD_ERR_OBJECTCLOSED_;
            if (v.vt == VT_ERROR) return DB_E_ERRORSOCCURRED_;
            VARIANT cp;
            HRESULT hr = safe_copy_variant_ind(&v, &cp);
            if (hr < 0) return hr;
            LONG ft = f->ado_type();
            if (ft == 3 /* adInteger */ && cp.vt != VT_I4 && cp.vt != VT_EMPTY && cp.vt != VT_NULL) {
                VARIANT coerced; tt_VariantInit(&coerced);
                hr = tt_VariantChangeType(&coerced, &cp, 0, VT_I4);
                tt_VariantClear(&cp);
                if (hr < 0) return DB_E_ERRORSOCCURRED_;
                cp = coerced;
            }
            VarBox nb = adopt_var(cp);
            pthread_mutex_lock(&mu_);
            if (pos < 0 || (size_t)pos >= mem_rows_.size()) {
                pthread_mutex_unlock(&mu_);
                return AD_ERR_NOCURRENTREC_;
            }
            if (fidx >= mem_rows_[(size_t)pos].size()) mem_rows_[(size_t)pos].resize(fidx + 1);
            mem_rows_[(size_t)pos][fidx] = std::move(nb);
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }

        ComBox<IUnknown> raw;
        ULONG_PTR hrow = 0;
        bool exact = false, nfind = false;
        HRESULT hr = ensure_current_row(raw, &hrow, &exact, &nfind);
        if (hr < 0) return hr;
        ULONG_PTR ord = f->col_ordinal();
        ULONG_PTR acc = get_or_create_write_acc(raw->ptr, ord);
        if (!acc) return E_FAIL;
        tt::CallRefs refs;
        IRowsetUpdate_ *upd = qi_guest<IRowsetUpdate_>(raw->ptr, IID_IRowsetUpdate_, {4});
        if (!upd) return E_NOINTERFACE;
        hold_com_safe(refs, upd);
        { tt::AppCall app; hr = upd->SetData(hrow, acc, &v); }
        return hr;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ ||
            *riid == IID_Recordset15_ || *riid == IID_Recordset20_ ||
            *riid == IID_Recordset21_ || *riid == IID__Recordset_) {
            AddRef(); *out = static_cast<_Recordset_ *>(this); return S_OK;
        }
        if (*riid == IID_ADORecordsetConstruction_) {
            AddRef(); *out = static_cast<ADORecordsetConstruction_ *>(&constr_); return S_OK;
        }
        if (*riid == IID_ISupportErrorInfo_) {
            AddRef(); *out = static_cast<ISupportErrorInfo_ *>(&sei_); return S_OK;
        }
        if (*riid == kIID_IPersistStream) {
            AddRef(); *out = static_cast<IPersistStream_p4 *>(&persist_stm_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Recordset_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Recordset_, kADORecordsetTable)
    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_AbsolutePosition(ADO_LONGPTR_ *p) override { if (!p || !tt_mem_writable(p, sizeof(ADO_LONGPTR_))) return E_POINTER; *p = -1; return S_OK; }
    HRESULT WINAPI put_AbsolutePosition(ADO_LONGPTR_) override { return S_OK; }
    HRESULT WINAPI putref_ActiveConnection(IDispatch *c) override
    {
        if (c && !tt_probe_com_slots(c, {})) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (c) { { tt::AppCall app; c->AddRef(); } v.vt = VT_DISPATCH; v.pdispVal = c; }
        VarBox nb = adopt_var(v), old;
        pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_ActiveConnection(VARIANT c) override
    {
        VARIANT cp;
        HRESULT hr = safe_copy_variant_ind(&c, &cp);
        if (hr < 0) return hr;
        VarBox nb = adopt_var(cp), old;
        pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_ActiveConnection(VARIANT *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(c);
        pthread_mutex_lock(&mu_); VarBox b = active_conn_; pthread_mutex_unlock(&mu_);
        if (b && b->v.vt != VT_EMPTY) return tt_VariantCopy(c, &b->v);
        c->vt = VT_DISPATCH;
        c->pdispVal = nullptr;
        return S_OK;
    }
    HRESULT WINAPI get_BOF(VARIANT_BOOL *bof) override
    {
        if (!bof || !tt_mem_writable(bof, sizeof(VARIANT_BOOL))) return E_POINTER;
        VARIANT_BOOL v;
        pthread_mutex_lock(&mu_);
        if (raw_rowset_ && raw_rowset_->ptr) {
            v = cur_bof_ ? VARIANT_TRUE : VARIANT_FALSE;
        } else {
            v = (row_count_ == 0 || row_pos_idx_ < 0) ? VARIANT_TRUE : VARIANT_FALSE;
        }
        pthread_mutex_unlock(&mu_);
        *bof = v;
        return S_OK;
    }
    HRESULT WINAPI get_Bookmark(VARIANT *bm) override
    {
        if (!bm || !tt_mem_writable(bm, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(bm);
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        bool exact = exact_scroll_;
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR hrow = cur_hrow_;
        ULONG_PTR bm_acc = bm_acc_;
        ADO_LONGPTR_ pos = row_pos_idx_;
        ADO_LONGPTR_ cnt = row_count_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) {
            if (pos < 0 || pos >= cnt) return AD_ERR_NOCURRENTREC_;
            bm->vt = VT_I4;
            bm->lVal = (LONG)(pos + 1);
            return S_OK;
        }
        if (!exact) return AD_ERR_FEATURENOTAVAIL_;
        if (!hrow || !bm_acc) return AD_ERR_NOCURRENTREC_;
        int32_t bmv = 0;
        if (!read_row_bm(raw->ptr, hrow, bm_acc, &bmv)) return E_FAIL;
        pthread_mutex_lock(&mu_);
        cur_bm_ = bmv;
        pthread_mutex_unlock(&mu_);
        bm->vt = VT_R8;
        bm->dblVal = (double)bmv;
        return S_OK;
    }
    HRESULT WINAPI put_Bookmark(VARIANT bm) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        bool exact = exact_scroll_;
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR old_hr = cur_hrow_;
        bool had_hr = has_cur_row_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);
        if (bm.vt == VT_EMPTY || bm.vt == VT_NULL) return AD_ERR_INVALIDARG_;
        if (!has_raw) return S_OK;
        if (!exact) return AD_ERR_FEATURENOTAVAIL_;
        VARIANT iv; tt_VariantInit(&iv);
        if (tt_VariantChangeType(&iv, &bm, 0, VT_I4) < 0) return AD_ERR_INVALIDARG_;
        int32_t want_bm = iv.lVal;
        tt::CallRefs refs;
        IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9});
        if (!loc) return E_NOINTERFACE;
        hold_com_safe(refs, loc);
        if (had_hr && old_hr) {
            release_old_row_with_addref(loc, old_hr);
        }
        ULONG_PTR got = 0, hslot = 0;
        ULONG_PTR *ph = &hslot;
        HRESULT hr;
        { tt::AppCall app; hr = loc->GetRowsAt(0, ch, sizeof(want_bm), (const BYTE *)&want_bm, 0, 1, &got, &ph); }
        refs.undo(loc);
        if (hr < 0 || got == 0) {
            pthread_mutex_lock(&mu_);
            cur_hrow_ = 0;
            has_cur_row_ = false;
            pthread_mutex_unlock(&mu_);
            return hr < 0 ? hr : AD_ERR_NOCURRENTREC_;
        }
        RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
        int32_t new_bm = want_bm;
        if (bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
        if (hh) hh->hrow = 0;
        pthread_mutex_lock(&mu_);
        cur_hrow_ = ph[0];
        cur_bm_ = new_bm;
        has_cur_row_ = true;
        cur_bof_ = false;
        cur_eof_ = false;
        row_fetched_once_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_CacheSize(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = tt::locked_copy(mu_, cache_size_); return S_OK; }
    HRESULT WINAPI put_CacheSize(LONG s) override { if (s <= 0) return E_INVALIDARG; pthread_mutex_lock(&mu_); cache_size_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_CursorType(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, cursor_type_); return S_OK; }
    HRESULT WINAPI put_CursorType(LONG t) override { pthread_mutex_lock(&mu_); cursor_type_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_EOF(VARIANT_BOOL *eof) override
    {
        if (!eof || !tt_mem_writable(eof, sizeof(VARIANT_BOOL))) return E_POINTER;
        VARIANT_BOOL v;
        pthread_mutex_lock(&mu_);
        if (raw_rowset_ && raw_rowset_->ptr) {
            v = cur_eof_ ? VARIANT_TRUE : VARIANT_FALSE;
        } else {
            v = (row_count_ == 0 || row_pos_idx_ >= row_count_) ? VARIANT_TRUE : VARIANT_FALSE;
        }
        pthread_mutex_unlock(&mu_);
        *eof = v;
        return S_OK;
    }
    HRESULT WINAPI get_Fields(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        ADOFieldsObj *f = ensure_fields();
        if (!f) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Fields_ *>(f);
        return S_OK;
    }
    HRESULT WINAPI get_LockType(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, lock_type_); return S_OK; }
    HRESULT WINAPI put_LockType(LONG t) override
    {
        if (t < 1 || t > 4) return AD_ERR_INVALIDARG_;
        pthread_mutex_lock(&mu_); lock_type_ = t; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_MaxRecords(ADO_LONGPTR_ *m) override { if (!m || !tt_mem_writable(m, sizeof(ADO_LONGPTR_))) return E_POINTER; *m = tt::locked_copy(mu_, max_records_); return S_OK; }
    HRESULT WINAPI put_MaxRecords(ADO_LONGPTR_ m) override { pthread_mutex_lock(&mu_); max_records_ = m; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_RecordCount(ADO_LONGPTR_ *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(ADO_LONGPTR_))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        bool exact = exact_scroll_;
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR ch = filter_chapter_;
        ADO_LONGPTR_ cnt = row_count_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) { *c = cnt; return S_OK; }
        if (!exact) { *c = -1; return S_OK; }
        tt::CallRefs refs;
        if (IRowsetExactScroll_ *es = qi_guest<IRowsetExactScroll_>(raw->ptr, IID_IRowsetExactScroll_, {14})) {
            hold_com_safe(refs, es);
            ULONG_PTR total = 0;
            HRESULT hr;
            { tt::AppCall app; hr = es->GetExactPosition(ch, 0, nullptr, nullptr, &total); }
            refs.undo(es);
            if (hr >= 0) { *c = (ADO_LONGPTR_)total; return S_OK; }
        }
        *c = -1;
        return S_OK;
    }
    HRESULT WINAPI putref_Source(IDispatch *s) override
    {
        if (s && !tt_probe_com_slots(s, {})) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (s) { { tt::AppCall app; s->AddRef(); } v.vt = VT_DISPATCH; v.pdispVal = s; }
        VarBox nb = adopt_var(v), old;
        pthread_mutex_lock(&mu_); old = std::move(source_); source_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Source(BSTR s) override
    {
        std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        v.vt = VT_BSTR; v.bstrVal = alloc_bstr(u);
        if (!v.bstrVal) return E_OUTOFMEMORY;
        VarBox nb = adopt_var(v), old;
        pthread_mutex_lock(&mu_); old = std::move(source_); source_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Source(VARIANT *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(s);
        pthread_mutex_lock(&mu_); VarBox b = source_; pthread_mutex_unlock(&mu_);
        return b ? tt_VariantCopy(s, &b->v) : S_OK;
    }
    HRESULT WINAPI AddNew(VARIANT, VARIANT) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR ch = filter_chapter_;
        bool exact = exact_scroll_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR old_hr = cur_hrow_;
        bool had_hr = has_cur_row_;
        if (!has_raw) {
            mem_rows_.emplace_back();
            row_count_ = (ADO_LONGPTR_)mem_rows_.size();
            row_pos_idx_ = row_count_ - 1;
            edit_mode_ = 2; /* adEditAdd */
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pthread_mutex_unlock(&mu_);

        tt::CallRefs refs;
        IAccessor_ *ia = qi_guest<IAccessor_>(raw->ptr, IID_IAccessor_, {3, 4, 6});
        if (!ia) return E_NOINTERFACE;
        hold_com_safe(refs, ia);
        IRowsetUpdate_ *upd = qi_guest<IRowsetUpdate_>(raw->ptr, IID_IRowsetUpdate_, {5});
        if (!upd) return E_NOINTERFACE;
        hold_com_safe(refs, upd);
        ULONG_PTR hacc = 0;
        HRESULT hr;
        { tt::AppCall app; hr = ia->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 0, nullptr, 0, &hacc, nullptr); }
        if (hr >= 0) {
            AccRefHold *ah = hold_acc_refs(refs, ia, hacc, 1);
            DWORD rc = 0;
            { tt::AppCall app; ia->AddRefAccessor(hacc, &rc); }
            if (ah) ah->refs_to_drop = 2;
            ULONG_PTR new_hrow = 0;
            { tt::AppCall app; hr = upd->InsertRow(ch, hacc, nullptr, &new_hrow); }
            if (ah) ah->refs_to_drop = 1;
            { tt::AppCall app; ia->ReleaseAccessor(hacc, &rc); }
            if (ah) ah->refs_to_drop = 0;
            { tt::AppCall app; ia->ReleaseAccessor(hacc, &rc); }
            if (hr >= 0) {
                RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, new_hrow);
                if (had_hr && old_hr) {
                    if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {6})) {
                        hold_com_safe(refs, rs);
                        { tt::AppCall app; rs->ReleaseRows(1, &old_hr, nullptr, nullptr, nullptr); }
                        refs.undo(rs);
                    }
                }
                int32_t new_bm = 0;
                if (exact && bm_acc) read_row_bm(raw->ptr, new_hrow, bm_acc, &new_bm);
                if (hh) hh->hrow = 0;
                pthread_mutex_lock(&mu_);
                cur_hrow_ = new_hrow;
                cur_bm_ = new_bm;
                has_cur_row_ = true;
                cur_bof_ = false;
                cur_eof_ = false;
                edit_mode_ = 2;
                pthread_mutex_unlock(&mu_);
            }
        }
        return hr;
    }
    HRESULT WINAPI CancelUpdate() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR hrow = cur_hrow_;
        bool had_row = has_cur_row_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) return S_OK;
        if (!had_row || !hrow) return AD_ERR_NOCURRENTREC_;

        tt::CallRefs refs;
        IRowsetUpdate_ *upd = qi_guest<IRowsetUpdate_>(raw->ptr, IID_IRowsetUpdate_, {8, 9});
        if (!upd) return E_NOINTERFACE;
        hold_com_safe(refs, upd);
        DWORD rstatus = 0;
        { tt::AppCall app; upd->GetRowStatus(ch, 1, &hrow, &rstatus); }
        ULONG_PTR undone_cnt = 0;
        ULONG_PTR *undone = nullptr;
        DWORD *ust = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = upd->Undo(ch, 1, &hrow, &undone_cnt, &undone, &ust); }
        if (undone) tt_CoTaskMemFree(undone);
        if (ust) tt_CoTaskMemFree(ust);
        refs.undo(upd);

        if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {3, 6})) {
            hold_com_safe(refs, rs);
            release_old_row_with_addref(rs, hrow);
            refs.undo(rs);
        }
        pthread_mutex_lock(&mu_);
        cur_hrow_ = 0;
        has_cur_row_ = false;
        edit_mode_ = 0;
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI Close() override
    {
        ComBox<IUnknown> old_raw, old_wrap;
        ComBox<ADOFieldsObj> flds;
        ULONG_PTR old_hrow = 0, old_ch = 0, old_bm = 0, old_seek = 0;
        bool old_had_hrow = false;
        std::unordered_map<ULONG_PTR, ULONG_PTR> old_r, old_w;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        state_ = 0;
        row_count_ = 0;
        row_pos_idx_ = -1;
        edit_mode_ = 0;
        mem_rows_.clear();
        old_raw = std::move(raw_rowset_);
        old_wrap = std::move(wrapped_rowset_);
        flds = fields_;
        old_hrow = cur_hrow_; old_had_hrow = has_cur_row_;
        old_ch = filter_chapter_;
        old_bm = bm_acc_;
        old_r.swap(read_accs_);
        old_w.swap(write_accs_);
        old_seek = seek_acc_; seek_acc_ = 0;
        cur_hrow_ = 0; has_cur_row_ = false; filter_chapter_ = 0; bm_acc_ = 0;
        columns_loaded_ = false; row_fetched_once_ = false; supports_mask_ = 0;
        pthread_mutex_unlock(&mu_);
        if (flds && flds->ptr) flds->ptr->clear();
        cleanup_rowset_out_of_lock(old_raw, old_hrow, old_had_hrow, old_ch, old_bm, old_r, old_w, old_seek);
        return S_OK;
    }
    HRESULT WINAPI Delete(LONG) override { return S_OK; }
    HRESULT WINAPI GetRows(LONG, VARIANT, VARIANT, VARIANT *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(v); return S_OK; }
    HRESULT WINAPI Move(ADO_LONGPTR_ n, VARIANT) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (row_count_ > 0) {
            ADO_LONGPTR_ base = row_pos_idx_ < 0 ? 0 : row_pos_idx_;
            if (n > row_count_ - base) row_pos_idx_ = row_count_;
            else if (n < -base) row_pos_idx_ = -1;
            else row_pos_idx_ = base + n;
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI MoveNext() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        if (!has_raw) {
            if (row_count_ > 0 && row_pos_idx_ < row_count_) row_pos_idx_++;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        ComBox<IUnknown> raw = raw_rowset_;
        bool exact = exact_scroll_;
        bool was_eof = cur_eof_;
        bool had_hr = has_cur_row_;
        ULONG_PTR old_hr = cur_hrow_;
        int32_t bm = cur_bm_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);

        tt::CallRefs refs;
        IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, exact ? std::initializer_list<size_t>{3, 6} : std::initializer_list<size_t>{3, 5, 6});
        if (!rs) return E_NOINTERFACE;
        hold_com_safe(refs, rs);
        if (had_hr && old_hr && !was_eof) {
            release_old_row_with_addref(rs, old_hr);
        }
        ULONG_PTR got = 0, hslot = 0;
        ULONG_PTR *ph = &hslot;
        HRESULT hr = E_FAIL;
        if (exact) {
            if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                hold_com_safe(refs, loc);
                int32_t use_bm = bm ? bm : 1;
                { tt::AppCall app; hr = loc->GetRowsAt(0, ch, sizeof(use_bm), (const BYTE *)&use_bm, 1, 1, &got, &ph); }
                refs.undo(loc);
            }
        } else {
            { tt::AppCall app; hr = rs->GetNextRows(ch, 0, 1, &got, &ph); }
        }
        refs.undo(rs);
        if (was_eof) return AD_ERR_NOCURRENTREC_;
        if (hr >= 0 && got > 0) {
            RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
            int32_t new_bm = bm + 1;
            if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
            if (hh) hh->hrow = 0;
            pthread_mutex_lock(&mu_);
            cur_hrow_ = ph[0];
            cur_bm_ = new_bm;
            has_cur_row_ = true;
            cur_bof_ = false;
            cur_eof_ = false;
            row_fetched_once_ = true;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pthread_mutex_lock(&mu_);
        cur_hrow_ = 0;
        has_cur_row_ = false;
        cur_eof_ = true;
        row_fetched_once_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI MovePrevious() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        if (!has_raw) {
            if (row_count_ > 0 && row_pos_idx_ >= 0) row_pos_idx_--;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        ComBox<IUnknown> raw = raw_rowset_;
        bool exact = exact_scroll_;
        bool had_hr = has_cur_row_;
        ULONG_PTR old_hr = cur_hrow_;
        int32_t bm = cur_bm_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);

        tt::CallRefs refs;
        IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, exact ? std::initializer_list<size_t>{3, 6} : std::initializer_list<size_t>{3, 5, 6});
        if (!rs) return E_NOINTERFACE;
        hold_com_safe(refs, rs);
        if (had_hr && old_hr) {
            release_old_row_with_addref(rs, old_hr);
        }
        ULONG_PTR got = 0, hslot = 0;
        ULONG_PTR *ph = &hslot;
        HRESULT hr = E_FAIL;
        if (exact) {
            if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                hold_com_safe(refs, loc);
                int32_t use_bm = bm ? bm : 1;
                { tt::AppCall app; hr = loc->GetRowsAt(0, ch, sizeof(use_bm), (const BYTE *)&use_bm, -1, -1, &got, &ph); }
                refs.undo(loc);
            }
        } else {
            { tt::AppCall app; hr = rs->GetNextRows(ch, -1, -1, &got, &ph); }
        }
        refs.undo(rs);
        if (hr >= 0 && got > 0) {
            RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
            int32_t new_bm = bm > 1 ? bm - 1 : 1;
            if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
            if (hh) hh->hrow = 0;
            pthread_mutex_lock(&mu_);
            cur_hrow_ = ph[0];
            cur_bm_ = new_bm;
            has_cur_row_ = true;
            cur_bof_ = false;
            cur_eof_ = false;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pthread_mutex_lock(&mu_);
        cur_hrow_ = 0;
        has_cur_row_ = false;
        cur_bof_ = true;
        cur_eof_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI MoveFirst() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        if (!has_raw) {
            row_pos_idx_ = row_count_ > 0 ? 0 : -1;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        ComBox<IUnknown> raw = raw_rowset_;
        bool exact = exact_scroll_;
        bool had_hr = has_cur_row_;
        ULONG_PTR old_hr = cur_hrow_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);

        tt::CallRefs refs;
        IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, exact ? std::initializer_list<size_t>{3, 6} : std::initializer_list<size_t>{5, 6, 7});
        if (!rs) return E_NOINTERFACE;
        hold_com_safe(refs, rs);
        if (had_hr && old_hr) {
            if (exact) release_old_row_with_addref(rs, old_hr);
            else { tt::AppCall app; rs->ReleaseRows(1, &old_hr, nullptr, nullptr, nullptr); }
        } else if (!exact) {
            ULONG_PTR zero_hr = 0;
            { tt::AppCall app; rs->ReleaseRows(1, &zero_hr, nullptr, nullptr, nullptr); }
        }
        ULONG_PTR got = 0, hslot = 0;
        ULONG_PTR *ph = &hslot;
        HRESULT hr = E_FAIL;
        if (exact) {
            if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                hold_com_safe(refs, loc);
                BYTE first_bm = 1 /* DBBMK_FIRST */;
                { tt::AppCall app; hr = loc->GetRowsAt(0, ch, 1, &first_bm, 0, 1, &got, &ph); }
                refs.undo(loc);
            }
        } else {
            { tt::AppCall app; rs->RestartPosition(ch); hr = rs->GetNextRows(ch, 0, 1, &got, &ph); }
        }
        refs.undo(rs);
        if (hr >= 0 && got > 0) {
            RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
            int32_t new_bm = 1;
            if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
            if (hh) hh->hrow = 0;
            pthread_mutex_lock(&mu_);
            cur_hrow_ = ph[0];
            cur_bm_ = new_bm;
            has_cur_row_ = true;
            cur_bof_ = false;
            cur_eof_ = false;
            row_fetched_once_ = true;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pthread_mutex_lock(&mu_);
        cur_hrow_ = 0;
        has_cur_row_ = false;
        cur_bof_ = true;
        cur_eof_ = true;
        row_fetched_once_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI MoveLast() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        row_pos_idx_ = row_count_ > 0 ? row_count_ - 1 : -1;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Open(VARIANT src, VARIANT conn_var, LONG ct, LONG lt, LONG) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTOPEN_; }
        if (ct >= 0) cursor_type_ = ct;
        if (lt >= 1 && lt <= 4) lock_type_ = lt;
        VarBox ac = active_conn_;
        VarBox sv = source_;
        ComBox<ADOFieldsObj> flds = fields_;
        pthread_mutex_unlock(&mu_);

        std::u16string tbl;
        if (src.vt == VT_BSTR && src.bstrVal) safe_read_wstr(src.bstrVal, &tbl, true);
        else if (sv && sv->v.vt == VT_BSTR && sv->v.bstrVal) safe_read_wstr(sv->v.bstrVal, &tbl, true);

        IUnknown *conn_unk = nullptr;
        bool has_conn_str = false;
        if (conn_var.vt == VT_UNKNOWN && conn_var.punkVal) conn_unk = conn_var.punkVal;
        else if (conn_var.vt == VT_DISPATCH && conn_var.pdispVal) conn_unk = conn_var.pdispVal;
        else if (conn_var.vt == VT_BSTR && conn_var.bstrVal) has_conn_str = true;
        else if (ac && ac->v.vt == VT_UNKNOWN && ac->v.punkVal) conn_unk = ac->v.punkVal;
        else if (ac && ac->v.vt == VT_DISPATCH && ac->v.pdispVal) conn_unk = ac->v.pdispVal;
        else if (ac && ac->v.vt == VT_BSTR && ac->v.bstrVal) has_conn_str = true;
        if (conn_unk && !tt_probe_com_slots(conn_unk, {})) return E_INVALIDARG;

        LONG nfields = 0;
        if (flds && flds->ptr) flds->ptr->get_Count(&nfields);
        if (!conn_unk && !has_conn_str && nfields == 0) return AD_ERR_INVALIDCONN_;

        if (conn_unk && !tbl.empty()) {
            tt::CallRefs refs;
            if (ADOConnectionConstruction15_ *cc = qi_guest<ADOConnectionConstruction15_>(conn_unk, IID_ADOConnectionConstruction15_, {4})) {
                hold_com_safe(refs, cc);
                IUnknown *sess = nullptr;
                HRESULT shr;
                { tt::AppCall app; shr = cc->get_Session(&sess); }
                if (shr == S_OK && sess && tt_probe_com_slots(sess, {})) {
                    hold_com_safe(refs, sess);
                    if (IUnknown *cmd_cre = qi_guest<IUnknown>(sess, IID_IDBCreateCommand_))
                        tt::com_release_safe(cmd_cre);
                    if (IOpenRowset_ *orst = qi_guest<IOpenRowset_>(sess, IID_IOpenRowset_, {3})) {
                        hold_com_safe(refs, orst);
                        DBID_ table_id{};
                        table_id.eKind = 2 /* DBKIND_NAME */;
                        table_id.uName.pwszName = (WCHAR *)tbl.c_str();

                        DBPROP_ rp[17] = {};
                        auto set_bool_prop = [](DBPROP_ &p, DWORD id, DWORD opt) {
                            p.dwPropertyID = id;
                            p.dwOptions = opt;
                            tt_VariantInit(&p.vValue);
                            p.vValue.vt = VT_BOOL;
                            p.vValue.boolVal = VARIANT_TRUE;
                        };
                        set_bool_prop(rp[0],  0x007e /* DBPROP_IRowset */,              0);
                        set_bool_prop(rp[1],  0x007b /* DBPROP_IColumnsRowset */,       1);
                        set_bool_prop(rp[2],  0x009f /* DBPROP_IRowsetIndex */,         1);
                        set_bool_prop(rp[3],  0x0117 /* DBPROP_IRowsetCurrentIndex */,  1);
                        set_bool_prop(rp[4],  0x0058 /* DBPROP_OTHERUPDATEDELETE */,    0);
                        set_bool_prop(rp[5],  0x0059 /* DBPROP_OWNINSERT */,            0);
                        set_bool_prop(rp[6],  0x005a /* DBPROP_OWNUPDATEDELETE */,      0);
                        set_bool_prop(rp[7],  0x0013 /* DBPROP_CANHOLDROWS */,          0);
                        set_bool_prop(rp[8],  0x0015 /* DBPROP_CANSCROLLBACKWARDS */,   0);
                        set_bool_prop(rp[9],  0x0082 /* DBPROP_IRowsetLocate */,        0);
                        set_bool_prop(rp[10], 0x007f /* DBPROP_IRowsetChange */,        0);
                        set_bool_prop(rp[11], 0x0086 /* DBPROP_IRowsetUpdate */,        0);
                        rp[12].dwPropertyID = 0x0075 /* DBPROP_UPDATABILITY */;
                        rp[12].dwOptions = 0;
                        tt_VariantInit(&rp[12].vValue);
                        rp[12].vValue.vt = VT_I4;
                        rp[12].vValue.lVal = 7 /* CHANGE | DELETE | INSERT */;
                        set_bool_prop(rp[13], 0x0084 /* DBPROP_IRowsetResynch */,       0);
                        set_bool_prop(rp[14], 0x0066 /* DBPROP_REMOVEDELETED */,        0);
                        set_bool_prop(rp[15], 0x0012 /* DBPROP_CANFETCHBACKWARDS */,    0);
                        set_bool_prop(rp[16], 0x0089 /* DBPROP_ISequentialStream */,    0);

                        DBPROP_ pp[3] = {};
                        set_bool_prop(pp[0], 4 /* KAGPROP_POSITIONONNEWROW */, 0);
                        pp[1].dwPropertyID = 7 /* KAGPROP_CONCURRENCY */;
                        pp[1].dwOptions = 0;
                        tt_VariantInit(&pp[1].vValue);
                        pp[1].vValue.vt = VT_I4;
                        pp[1].vValue.lVal = 0x0B /* ROWVER | VALUES | READ_ONLY */;
                        set_bool_prop(pp[2], 13 /* KAGPROP_FORCENOREEXECUTE */, 0);

                        DBPROPSET_ psets[2] = {};
                        psets[0].rgProperties = rp;
                        psets[0].cProperties = 17;
                        psets[0].guidPropertySet = DBPROPSET_ROWSET_;
                        psets[1].rgProperties = pp;
                        psets[1].cProperties = 3;
                        psets[1].guidPropertySet = DBPROPSET_PROVIDERROWSET_;

                        IUnknown *raw_rs = nullptr;
                        HRESULT ohr;
                        { tt::AppCall app; ohr = orst->OpenRowset(nullptr, &table_id, nullptr, IID_IUnknown, 2, psets, &raw_rs); }
                        refs.undo(orst);
                        if (ohr >= 0 && raw_rs) {
                            hold_com_safe(refs, raw_rs);
                            attach_rowset(raw_rs, false);
                            refs.undo(raw_rs);
                        }
                    }
                    refs.undo(sess);
                } else if (shr == S_OK && sess) {
                    tt::com_release_safe(sess);
                }
                refs.undo(cc);
            }
        }

        pthread_mutex_lock(&mu_);
        bool need_wrap = !wrapped_rowset_;
        pthread_mutex_unlock(&mu_);
        if (need_wrap) {
            auto *wrap = new (std::nothrow) ADORowsetWrapperObj(nullptr);
            if (wrap) {
                ComBox<IUnknown> nb = adopt_com(static_cast<IUnknown *>(wrap));
                pthread_mutex_lock(&mu_);
                if (!wrapped_rowset_) wrapped_rowset_ = std::move(nb);
                pthread_mutex_unlock(&mu_);
            }
        }
        pthread_mutex_lock(&mu_);
        if (ct >= 0) cursor_type_ = ct;
        if (lt >= 1 && lt <= 4) lock_type_ = lt;
        if (!conn_unk && !has_conn_str && nfields > 0) cursor_loc_ = 3; /* adUseClient */
        mem_rows_.clear();
        row_count_ = 0;
        row_pos_idx_ = -1;
        edit_mode_ = 0;
        state_ = 1; /* adStateOpen */
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Requery(LONG) override { return S_OK; }
    HRESULT WINAPI _xResync(LONG) override { return S_OK; }
    HRESULT WINAPI Update(VARIANT fields_arg, VARIANT val_arg) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ULONG_PTR hrow = cur_hrow_;
        bool had_row = has_cur_row_;
        ComBox<ADOFieldsObj> flds = fields_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) return S_OK;
        if (!had_row || !hrow) return AD_ERR_NOCURRENTREC_;
        if (fields_arg.vt == VT_ERROR || fields_arg.vt == VT_EMPTY) return S_OK;

        ULONG_PTR ord = 0;
        if (flds && flds->ptr) {
            if (fields_arg.vt == VT_BSTR && fields_arg.bstrVal) {
                std::u16string nm;
                if (!safe_read_wstr(fields_arg.bstrVal, &nm, true)) return E_INVALIDARG;
                if (!flds->ptr->find_field(nm, &ord, nullptr)) return AD_ERR_ITEMNOTFOUND_;
            } else {
                LONG idx = 0;
                if (!ado_variant_to_index(&fields_arg, &idx) || idx < 0 || !flds->ptr->get_field_by_index((size_t)idx, &ord))
                    return AD_ERR_ITEMNOTFOUND_;
            }
        }
        if (!ord) return AD_ERR_ITEMNOTFOUND_;

        tt::CallRefs refs;
        IAccessor_ *ia = qi_guest<IAccessor_>(raw->ptr, IID_IAccessor_, {3, 4, 6});
        if (!ia) return E_NOINTERFACE;
        hold_com_safe(refs, ia);
        IRowsetUpdate_ *upd = qi_guest<IRowsetUpdate_>(raw->ptr, IID_IRowsetUpdate_, {4});
        if (!upd) return E_NOINTERFACE;
        hold_com_safe(refs, upd);
        DBBINDING_ b{};
        b.iOrdinal = ord;
        b.obValue = 0;
        b.dwPart = 1u /* DBPART_VALUE */;
        b.dwMemOwner = 0;
        b.cbMaxLen = sizeof(VARIANT);
        b.wType = VT_VARIANT;
        ULONG_PTR hacc = 0;
        HRESULT hr;
        { tt::AppCall app; hr = ia->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 1, &b, 0, &hacc, nullptr); }
        if (hr >= 0) {
            AccRefHold *ah = hold_acc_refs(refs, ia, hacc, 1);
            DWORD rc = 0;
            { tt::AppCall app; ia->AddRefAccessor(hacc, &rc); }
            if (ah) ah->refs_to_drop = 2;
            { tt::AppCall app; hr = upd->SetData(hrow, hacc, &val_arg); }
            if (ah) ah->refs_to_drop = 1;
            { tt::AppCall app; ia->ReleaseAccessor(hacc, &rc); }
            if (ah) ah->refs_to_drop = 0;
            { tt::AppCall app; ia->ReleaseAccessor(hacc, &rc); }
        }
        return hr;
    }
    HRESULT WINAPI get_AbsolutePage(ADO_LONGPTR_ *p) override { if (!p || !tt_mem_writable(p, sizeof(ADO_LONGPTR_))) return E_POINTER; *p = -1; return S_OK; }
    HRESULT WINAPI put_AbsolutePage(ADO_LONGPTR_) override { return S_OK; }
    HRESULT WINAPI get_EditMode(LONG *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (row_pos_idx_ < 0 || row_pos_idx_ >= row_count_) { pthread_mutex_unlock(&mu_); return AD_ERR_NOCURRENTREC_; }
        LONG em = edit_mode_;
        pthread_mutex_unlock(&mu_);
        *m = em;
        return S_OK;
    }
    HRESULT WINAPI get_Filter(VARIANT *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(c);
        pthread_mutex_lock(&mu_); VarBox b = filter_; pthread_mutex_unlock(&mu_);
        return b ? tt_VariantCopy(c, &b->v) : S_OK;
    }
    HRESULT WINAPI put_Filter(VARIANT c) override
    {
        if (c.vt == VT_EMPTY || c.vt == VT_NULL) return AD_ERR_INVALIDARG_;
        VARIANT cp;
        HRESULT hr = safe_copy_variant_ind(&c, &cp);
        if (hr < 0) return hr;

        pthread_mutex_lock(&mu_);
        LONG st = state_;
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ComBox<ADOFieldsObj> flds = fields_;
        bool exact = exact_scroll_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR old_hrow = cur_hrow_;
        bool had_hr = has_cur_row_;
        ULONG_PTR old_ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);

        if (cp.vt == VT_BSTR && cp.bstrVal && cp.bstrVal[0]) {
            std::u16string crit, col, val;
            DWORD op = 0;
            if (!safe_read_wstr(cp.bstrVal, &crit, true) || !ado_parse_criteria(crit, &col, &op, &val)) {
                tt_VariantClear(&cp);
                return AD_ERR_INVALIDARG_;
            }
            if (st != 0) {
                ULONG_PTR ord = 0;
                if (!flds || !flds->ptr || !flds->ptr->find_field(col, &ord, nullptr)) {
                    tt_VariantClear(&cp);
                    return AD_ERR_ITEMNOTFOUND_;
                }
                if (has_raw) {
                    tt::CallRefs refs;
                    if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, exact ? std::initializer_list<size_t>{3, 6} : std::initializer_list<size_t>{3, 5, 6, 7})) {
                        hold_com_safe(refs, rs);
                        if (had_hr && old_hrow) {
                            release_old_row_with_addref(rs, old_hrow);
                        }
                        ULONG_PTR wacc = get_or_create_write_acc(raw->ptr, ord);
                        if (IAccessor_ *ia = wacc ? qi_guest<IAccessor_>(raw->ptr, IID_IAccessor_, {3, 6}) : nullptr) {
                            hold_com_safe(refs, ia);
                            DWORD rc = 0;
                            { tt::AppCall app; ia->AddRefAccessor(wacc, &rc); }
                            AccRefHold *ah = hold_acc_refs(refs, ia, wacc, 1);
                            ULONG_PTR new_ch = 0;
                            if (IRowsetView_ *rv = qi_guest<IRowsetView_>(raw->ptr, IID_IRowsetView_, {3})) {
                                hold_com_safe(refs, rv);
                                IViewChapter_ *vc = nullptr;
                                HRESULT cvhr;
                                { tt::AppCall app; cvhr = rv->CreateView(nullptr, IID_IViewChapter_, (IUnknown **)&vc); }
                                if (cvhr == S_OK && vc && tt_probe_com_slots(vc, {4})) {
                                    hold_com_safe(refs, vc);
                                    if (IViewFilter_ *vf = qi_guest<IViewFilter_>(vc, IID_IViewFilter_, {5})) {
                                        hold_com_safe(refs, vf);
                                        BSTR fb = alloc_bstr(val);
                                        if (fb) refs.hold(fb, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
                                        VARIANT fv; tt_VariantInit(&fv);
                                        fv.vt = VT_BSTR; fv.bstrVal = fb;
                                        { tt::AppCall app; vf->SetFilter(wacc, 1, &op, &fv); }
                                        if (fb) refs.undo(fb);
                                        refs.undo(vf);
                                    }
                                    { tt::AppCall app; vc->OpenViewChapter(0, &new_ch); }
                                    refs.undo(vc);
                                } else if (cvhr == S_OK && vc) {
                                    tt::com_release_safe(vc);
                                }
                                refs.undo(rv);
                            }
                            if (ah) ah->refs_to_drop = 0;
                            { tt::AppCall app; ia->ReleaseAccessor(wacc, &rc); }
                            refs.undo(ia);
                            ULONG_PTR got = 0, hslot = 0;
                            ULONG_PTR *ph = &hslot;
                            HRESULT fhr = E_FAIL;
                            if (exact) {
                                if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                                    hold_com_safe(refs, loc);
                                    BYTE first_bm = 1;
                                    { tt::AppCall app; fhr = loc->GetRowsAt(0, new_ch, 1, &first_bm, 0, 1, &got, &ph); }
                                    refs.undo(loc);
                                }
                            } else {
                                { tt::AppCall app; rs->RestartPosition(new_ch); fhr = rs->GetNextRows(new_ch, 0, 1, &got, &ph); }
                            }
                            RawHrowHold *hh = (fhr >= 0 && got > 0) ? hold_raw_hrow(refs, raw->ptr, ph[0]) : nullptr;
                            int32_t new_bm = 1;
                            if (fhr >= 0 && got > 0 && exact && bm_acc)
                                read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
                            if (old_ch && old_ch != new_ch) {
                                if (IChapteredRowset_ *cr = qi_guest<IChapteredRowset_>(raw->ptr, IID_IChapteredRowset_, {4})) {
                                    hold_com_safe(refs, cr);
                                    { tt::AppCall app; cr->ReleaseChapter(old_ch, nullptr); }
                                    refs.undo(cr);
                                }
                            }
                            if (hh) hh->hrow = 0;
                            pthread_mutex_lock(&mu_);
                            filter_chapter_ = new_ch;
                            cur_hrow_ = (fhr >= 0 && got > 0) ? ph[0] : 0;
                            cur_bm_ = new_bm;
                            has_cur_row_ = (fhr >= 0 && got > 0);
                            cur_bof_ = !has_cur_row_;
                            cur_eof_ = !has_cur_row_;
                            pthread_mutex_unlock(&mu_);
                        }
                        refs.undo(rs);
                    }
                }
            }
        } else if (has_raw && st != 0 && ((cp.vt == VT_BSTR && (!cp.bstrVal || !cp.bstrVal[0])) || (cp.vt == VT_I4 && cp.lVal == 0))) {
            /* Clear filter chapter */
            tt::CallRefs refs;
            if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, exact ? std::initializer_list<size_t>{3, 6} : std::initializer_list<size_t>{3, 5, 6, 7})) {
                hold_com_safe(refs, rs);
                if (had_hr && old_hrow) {
                    release_old_row_with_addref(rs, old_hrow);
                }
                ULONG_PTR got = 0, hslot = 0;
                ULONG_PTR *ph = &hslot;
                HRESULT fhr = E_FAIL;
                if (exact) {
                    if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                        hold_com_safe(refs, loc);
                        BYTE first_bm = 1;
                        { tt::AppCall app; fhr = loc->GetRowsAt(0, 0, 1, &first_bm, 0, 1, &got, &ph); }
                        refs.undo(loc);
                    }
                } else {
                    { tt::AppCall app; rs->RestartPosition(0); fhr = rs->GetNextRows(0, 0, 1, &got, &ph); }
                }
                RawHrowHold *hh = (fhr >= 0 && got > 0) ? hold_raw_hrow(refs, raw->ptr, ph[0]) : nullptr;
                int32_t new_bm = 1;
                if (fhr >= 0 && got > 0 && exact && bm_acc)
                    read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
                refs.undo(rs);
                if (old_ch) {
                    if (IChapteredRowset_ *cr = qi_guest<IChapteredRowset_>(raw->ptr, IID_IChapteredRowset_, {4})) {
                        hold_com_safe(refs, cr);
                        { tt::AppCall app; cr->ReleaseChapter(old_ch, nullptr); }
                        refs.undo(cr);
                    }
                }
                if (hh) hh->hrow = 0;
                pthread_mutex_lock(&mu_);
                filter_chapter_ = 0;
                cur_hrow_ = (fhr >= 0 && got > 0) ? ph[0] : 0;
                cur_bm_ = new_bm;
                has_cur_row_ = (fhr >= 0 && got > 0);
                cur_bof_ = !has_cur_row_;
                cur_eof_ = !has_cur_row_;
                pthread_mutex_unlock(&mu_);
            }
        }

        VarBox nb = adopt_var(cp), old;
        pthread_mutex_lock(&mu_); old = std::move(filter_); filter_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_PageCount(ADO_LONGPTR_ *c) override { if (!c || !tt_mem_writable(c, sizeof(ADO_LONGPTR_))) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI get_PageSize(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = tt::locked_copy(mu_, page_size_); return S_OK; }
    HRESULT WINAPI put_PageSize(LONG s) override { if (s <= 0) return E_INVALIDARG; pthread_mutex_lock(&mu_); page_size_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Sort(BSTR *c) override { pthread_mutex_lock(&mu_); std::u16string s = sort_; pthread_mutex_unlock(&mu_); return copy_bstr_out(s, c); }
    HRESULT WINAPI put_Sort(BSTR c) override { std::u16string s; if (!safe_read_wstr(c, &s, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); sort_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Status(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = 0; return S_OK; }
    HRESULT WINAPI get_State(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = tt::locked_copy(mu_, state_); return S_OK; }
    HRESULT WINAPI _xClone(_Recordset_ **o) override { return Clone(0, o); }
    HRESULT WINAPI UpdateBatch(LONG) override { return S_OK; }
    HRESULT WINAPI CancelBatch(LONG) override { return S_OK; }
    HRESULT WINAPI get_CursorLocation(LONG *l) override { if (!l || !tt_mem_writable(l, sizeof(LONG))) return E_POINTER; *l = tt::locked_copy(mu_, cursor_loc_); return S_OK; }
    HRESULT WINAPI put_CursorLocation(LONG l) override { pthread_mutex_lock(&mu_); cursor_loc_ = l; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI NextRecordset(VARIANT *ra, _Recordset_ **rs) override
    {
        if (ra && !tt_mem_writable(ra, sizeof(VARIANT))) return E_POINTER;
        if (!rs || !tt_mem_writable(rs, sizeof(_Recordset_ *))) return E_POINTER;
        if (ra) { tt_VariantInit(ra); ra->vt = VT_I4; ra->lVal = 0; }
        *rs = nullptr;
        return S_OK;
    }
    HRESULT WINAPI Supports(LONG opts, VARIANT_BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        DWORD mask = (state_ != 0) ? supports_mask_ : 0u;
        pthread_mutex_unlock(&mu_);
        DWORD req = (DWORD)opts;
        *r = (req != 0 && (mask & req) == req) ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_Collect(VARIANT idx, VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(v);
        pthread_mutex_lock(&mu_); ComBox<ADOFieldsObj> flds = fields_; pthread_mutex_unlock(&mu_);
        if (!flds || !flds->ptr) return AD_ERR_ITEMNOTFOUND_;
        Field_ *f = nullptr;
        HRESULT hr = flds->ptr->get_Item(idx, &f);
        if (hr < 0 || !f) return hr < 0 ? hr : AD_ERR_ITEMNOTFOUND_;
        hr = f->get_Value(v);
        f->Release();
        return hr;
    }
    HRESULT WINAPI put_Collect(VARIANT idx, VARIANT v) override
    {
        pthread_mutex_lock(&mu_); ComBox<ADOFieldsObj> flds = fields_; pthread_mutex_unlock(&mu_);
        if (!flds || !flds->ptr) return AD_ERR_ITEMNOTFOUND_;
        Field_ *f = nullptr;
        HRESULT hr = flds->ptr->get_Item(idx, &f);
        if (hr < 0 || !f) return hr < 0 ? hr : AD_ERR_ITEMNOTFOUND_;
        hr = f->put_Value(v);
        f->Release();
        return hr;
    }
    HRESULT WINAPI get_MarshalOptions(LONG *o) override { if (!o || !tt_mem_writable(o, sizeof(LONG))) return E_POINTER; *o = tt::locked_copy(mu_, marshal_opts_); return S_OK; }
    HRESULT WINAPI put_MarshalOptions(LONG o) override { pthread_mutex_lock(&mu_); marshal_opts_ = o; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Find(BSTR criteria, LONG skip, LONG dir, VARIANT) override
    {
        (void)skip; (void)dir;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ComBox<ADOFieldsObj> flds = fields_;
        bool exact = exact_scroll_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR hrow = cur_hrow_;
        bool had_hr = has_cur_row_;
        int32_t bm = cur_bm_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) return S_OK;

        /* Win11 msado15 reads current bookmark on exact-scroll rowsets before validating criteria */
        if (exact && had_hr && hrow && bm_acc) {
            read_row_bm(raw->ptr, hrow, bm_acc, &bm);
        }
        std::u16string crit, col, val;
        DWORD op = 0;
        if (!criteria || !safe_read_wstr(criteria, &crit, true) || !ado_parse_criteria(crit, &col, &op, &val))
            return AD_ERR_INVALIDARG_;

        ULONG_PTR ord = 0;
        if (!flds || !flds->ptr || !flds->ptr->find_field(col, &ord, nullptr))
            return AD_ERR_ITEMNOTFOUND_;

        ULONG_PTR wacc = get_or_create_write_acc(raw->ptr, ord);
        if (!wacc) return E_FAIL;
        tt::CallRefs refs;
        IAccessor_ *ia = qi_guest<IAccessor_>(raw->ptr, IID_IAccessor_, {3, 6});
        if (!ia) return E_NOINTERFACE;
        hold_com_safe(refs, ia);
        IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {3, 6});
        if (!rs) return E_NOINTERFACE;
        hold_com_safe(refs, rs);
        IRowsetFind_ *rf = qi_guest<IRowsetFind_>(raw->ptr, IID_IRowsetFind_, {3});
        if (!rf) return E_NOINTERFACE;
        hold_com_safe(refs, rf);

        DWORD rc = 0;
        { tt::AppCall app; ia->AddRefAccessor(wacc, &rc); }
        AccRefHold *ah = hold_acc_refs(refs, ia, wacc, 1);
        if (had_hr && hrow) {
            release_old_row_with_addref(rs, hrow);
        }
        BSTR fb = alloc_bstr(val);
        if (fb) refs.hold(fb, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
        VARIANT fv; tt_VariantInit(&fv);
        fv.vt = VT_BSTR; fv.bstrVal = fb;
        ULONG_PTR got = 0, hslot = 0;
        ULONG_PTR *ph = &hslot;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = rf->FindNextRow(ch, wacc, &fv, op,
                                 exact ? sizeof(bm) : 0, exact ? (const BYTE *)&bm : nullptr,
                                 exact ? 0 : -1, 1, &got, &ph);
        }
        if (fb) refs.undo(fb);
        if (hr >= 0 && got > 0) {
            RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
            int32_t new_bm = bm;
            if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
            if (hh) hh->hrow = 0;
            pthread_mutex_lock(&mu_);
            cur_hrow_ = ph[0];
            cur_bm_ = new_bm;
            has_cur_row_ = true;
            cur_bof_ = false;
            cur_eof_ = false;
            pthread_mutex_unlock(&mu_);
        } else {
            pthread_mutex_lock(&mu_);
            cur_hrow_ = 0;
            has_cur_row_ = false;
            cur_eof_ = true;
            pthread_mutex_unlock(&mu_);
        }
        if (ah) ah->refs_to_drop = 0;
        { tt::AppCall app; ia->ReleaseAccessor(wacc, &rc); }
        return hr >= 0 ? S_OK : hr;
    }
    HRESULT WINAPI Cancel() override { return S_OK; }
    HRESULT WINAPI get_DataSource(IUnknown **ds) override
    {
        if (!ds || !tt_mem_writable(ds, sizeof(IUnknown *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = data_src_; pthread_mutex_unlock(&mu_);
        if (b && b->ptr) tt::com_addref_safe(b->ptr);
        *ds = b ? b->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI putref_DataSource(IUnknown *ds) override
    {
        if (ds && !tt_probe_com_slots(ds, {})) return E_INVALIDARG;
        if (ds) { tt::AppCall app; ds->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(ds), old;
        pthread_mutex_lock(&mu_); old = std::move(data_src_); data_src_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI _xSave(BSTR, LONG) override { return S_OK; }
    HRESULT WINAPI get_ActiveCommand(IDispatch **cmd) override
    {
        if (!cmd || !tt_mem_writable(cmd, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_); VarBox b = source_; pthread_mutex_unlock(&mu_);
        if (b && b->v.vt == VT_DISPATCH && b->v.pdispVal) {
            tt::com_addref_safe(b->v.pdispVal);
            *cmd = b->v.pdispVal;
            return S_OK;
        }
        *cmd = nullptr;
        return S_OK;
    }
    HRESULT WINAPI put_StayInSync(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); stay_in_sync_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_StayInSync(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, stay_in_sync_); return S_OK; }
    HRESULT WINAPI GetString(LONG, LONG, BSTR, BSTR, BSTR, BSTR *s) override { return copy_bstr_out(u"", s); }
    HRESULT WINAPI get_DataMember(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string d = data_member_; pthread_mutex_unlock(&mu_); return copy_bstr_out(d, s); }
    HRESULT WINAPI put_DataMember(BSTR s) override { std::u16string d; if (!safe_read_wstr(s, &d, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); data_member_ = std::move(d); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI CompareBookmarks(VARIANT, VARIANT, LONG *c) override { if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER; *c = 3; return S_OK; }
    HRESULT WINAPI Clone(LONG, _Recordset_ **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(_Recordset_ *))) return E_POINTER;
        auto *r = new (std::nothrow) ADORecordsetObj();
        if (!r) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = r;
        return S_OK;
    }
    HRESULT WINAPI Resync(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI Seek(VARIANT key_vals, LONG seek_opt) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        ComBox<ADOFieldsObj> flds = fields_;
        bool exact = exact_scroll_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR old_hr = cur_hrow_;
        bool had_hr = has_cur_row_;
        ULONG_PTR ch = filter_chapter_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) return S_OK;

        tt::CallRefs refs;
        IRowsetCurrentIndex_ *ci = qi_guest<IRowsetCurrentIndex_>(raw->ptr, IID_IRowsetCurrentIndex_, {3, 4});
        if (!ci) return E_NOINTERFACE;
        hold_com_safe(refs, ci);
        ULONG_PTR nkeys = 0;
        DBINDEXCOLUMNDESC_ *descs = nullptr;
        ULONG nps = 0;
        DBPROPSET_ *ps = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = ci->GetIndexInfo(&nkeys, &descs, &nps, &ps); }
        ULONG_PTR ord = 1;
        if (hr >= 0 && descs) {
            if (nkeys > 0 && descs[0].pColumnID && descs[0].pColumnID->eKind == 2 /* DBKIND_NAME */ && descs[0].pColumnID->uName.pwszName) {
                std::u16string col;
                if (safe_read_wstr(descs[0].pColumnID->uName.pwszName, &col, true) && flds && flds->ptr)
                    flds->ptr->find_field(col, &ord, nullptr);
            }
            for (ULONG_PTR i = 0; i < nkeys; i++) {
                if (descs[i].pColumnID) {
                    if (descs[i].pColumnID->eKind == 2 && descs[i].pColumnID->uName.pwszName)
                        tt_CoTaskMemFree(descs[i].pColumnID->uName.pwszName);
                    tt_CoTaskMemFree(descs[i].pColumnID);
                }
            }
            tt_CoTaskMemFree(descs);
        }
        if (ps) {
            for (ULONG i = 0; i < nps; i++) {
                if (ps[i].rgProperties) {
                    for (ULONG j = 0; j < ps[i].cProperties; j++) tt_VariantClear(&ps[i].rgProperties[j].vValue);
                    tt_CoTaskMemFree(ps[i].rgProperties);
                }
            }
            tt_CoTaskMemFree(ps);
        }
        if (hr < 0) return hr;

        IAccessor_ *ia = qi_guest<IAccessor_>(raw->ptr, IID_IAccessor_, {4});
        if (!ia) return E_NOINTERFACE;
        hold_com_safe(refs, ia);
        DBBINDING_ b{};
        b.iOrdinal = ord;
        b.obValue = 0;
        b.dwPart = 1u /* DBPART_VALUE */;
        b.dwMemOwner = 0;
        b.cbMaxLen = sizeof(VARIANT);
        b.wType = VT_VARIANT;
        ULONG_PTR hacc = 0;
        { tt::AppCall app; hr = ia->CreateAccessor(2 /* DBACCESSOR_ROWDATA */, 1, &b, 0, &hacc, nullptr); }
        refs.undo(ia);
        if (hr < 0) return hr;
        ULONG_PTR old_seek = 0;
        pthread_mutex_lock(&mu_);
        old_seek = seek_acc_;
        seek_acc_ = hacc;
        pthread_mutex_unlock(&mu_);
        if (old_seek) release_one_accessor(raw->ptr, old_seek);

        { tt::AppCall app; hr = ci->Seek(hacc, 1, &key_vals, (DWORD)seek_opt); }
        refs.undo(ci);
        if (hr < 0) return hr;

        if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {3, 5, 6})) {
            hold_com_safe(refs, rs);
            if (had_hr && old_hr) {
                release_old_row_with_addref(rs, old_hr);
            } else {
                ULONG_PTR z = 0;
                { tt::AppCall app; rs->AddRefRows(1, &z, nullptr, nullptr); rs->ReleaseRows(1, &z, nullptr, nullptr, nullptr); }
            }
            ULONG_PTR got = 0, hslot = 0;
            ULONG_PTR *ph = &hslot;
            HRESULT ghr;
            { tt::AppCall app; ghr = rs->GetNextRows(ch, 0, 1, &got, &ph); }
            refs.undo(rs);
            if (ghr >= 0 && got > 0) {
                RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
                int32_t new_bm = 1;
                if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
                if (hh) hh->hrow = 0;
                pthread_mutex_lock(&mu_);
                cur_hrow_ = ph[0];
                cur_bm_ = new_bm;
                has_cur_row_ = true;
                cur_bof_ = false;
                cur_eof_ = false;
                pthread_mutex_unlock(&mu_);
            } else {
                pthread_mutex_lock(&mu_);
                cur_hrow_ = 0;
                has_cur_row_ = false;
                cur_eof_ = true;
                pthread_mutex_unlock(&mu_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI put_Index(BSTR s) override
    {
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        index_ = u;
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        bool exact = exact_scroll_;
        ULONG_PTR bm_acc = bm_acc_;
        ULONG_PTR ch = filter_chapter_;
        ULONG_PTR old_hr = cur_hrow_;
        bool had_hr = has_cur_row_;
        pthread_mutex_unlock(&mu_);
        if (!has_raw) return S_OK;

        tt::CallRefs refs;
        if (IRowsetCurrentIndex_ *ci = qi_guest<IRowsetCurrentIndex_>(raw->ptr, IID_IRowsetCurrentIndex_, {7})) {
            hold_com_safe(refs, ci);
            DBID_ id{};
            id.eKind = 2 /* DBKIND_NAME */;
            id.uName.pwszName = (WCHAR *)u.c_str();
            HRESULT hr;
            { tt::AppCall app; hr = ci->SetIndex(&id); }
            refs.undo(ci);
            if (hr < 0) return hr;
            if (had_hr && old_hr) {
                if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {6})) {
                    hold_com_safe(refs, rs);
                    { tt::AppCall app; rs->ReleaseRows(1, &old_hr, nullptr, nullptr, nullptr); }
                    refs.undo(rs);
                }
            }
            ULONG_PTR got = 0, hslot = 0;
            ULONG_PTR *ph = &hslot;
            HRESULT fhr = E_FAIL;
            if (exact) {
                if (IRowsetLocate_ *loc = qi_guest<IRowsetLocate_>(raw->ptr, IID_IRowsetLocate_, {9})) {
                    hold_com_safe(refs, loc);
                    BYTE first_bm = 1;
                    { tt::AppCall app; fhr = loc->GetRowsAt(0, ch, 1, &first_bm, 0, 1, &got, &ph); }
                    refs.undo(loc);
                }
            } else {
                if (IRowset_ *rs = qi_guest<IRowset_>(raw->ptr, IID_IRowset_, {5, 7})) {
                    hold_com_safe(refs, rs);
                    { tt::AppCall app; rs->RestartPosition(ch); fhr = rs->GetNextRows(ch, 0, 1, &got, &ph); }
                    refs.undo(rs);
                }
            }
            if (fhr >= 0 && got > 0) {
                RawHrowHold *hh = hold_raw_hrow(refs, raw->ptr, ph[0]);
                int32_t new_bm = 1;
                if (exact && bm_acc) read_row_bm(raw->ptr, ph[0], bm_acc, &new_bm);
                if (hh) hh->hrow = 0;
                pthread_mutex_lock(&mu_);
                cur_hrow_ = ph[0];
                cur_bm_ = new_bm;
                has_cur_row_ = true;
                cur_bof_ = false;
                cur_eof_ = false;
                pthread_mutex_unlock(&mu_);
            } else {
                pthread_mutex_lock(&mu_);
                cur_hrow_ = 0;
                has_cur_row_ = false;
                cur_bof_ = true;
                cur_eof_ = true;
                pthread_mutex_unlock(&mu_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Index(BSTR *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool has_raw = (raw_rowset_ && raw_rowset_->ptr != nullptr);
        ComBox<IUnknown> raw = raw_rowset_;
        std::u16string u = index_;
        pthread_mutex_unlock(&mu_);
        if (has_raw) {
            tt::CallRefs refs;
            if (IRowsetCurrentIndex_ *ci = qi_guest<IRowsetCurrentIndex_>(raw->ptr, IID_IRowsetCurrentIndex_, {6})) {
                hold_com_safe(refs, ci);
                DBID_ *id = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = ci->GetIndex(&id); }
                refs.undo(ci);
                if (hr >= 0 && id) {
                    std::u16string got;
                    if (id->eKind == 2 && id->uName.pwszName) {
                        safe_read_wstr(id->uName.pwszName, &got, true);
                        tt_CoTaskMemFree(id->uName.pwszName);
                    }
                    tt_CoTaskMemFree(id);
                    return copy_bstr_out(got, s);
                }
            }
        }
        return copy_bstr_out(u, s);
    }
    HRESULT WINAPI Save(VARIANT, LONG) override { return S_OK; }
};

HRESULT WINAPI ADOFieldObj::get_Value(VARIANT *v)
{
    if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER;
    pthread_mutex_lock(&mu_);
    ADORecordsetObj *rs = (rs_ && rs_->try_addref()) ? rs_ : nullptr;
    bool det = detached_;
    VarBox b = value_;
    pthread_mutex_unlock(&mu_);
    if (det) { if (rs) rs->Release(); tt_VariantInit(v); return AD_ERR_OBJECTNOTSET_; }
    if (rs) {
        HRESULT hr = rs->field_get_value(this, v);
        rs->Release();
        return hr;
    }
    tt_VariantInit(v);
    return b ? tt_VariantCopy(v, &b->v) : S_OK;
}
HRESULT WINAPI ADOFieldObj::put_Value(VARIANT v)
{
    pthread_mutex_lock(&mu_);
    ADORecordsetObj *rs = (rs_ && rs_->try_addref()) ? rs_ : nullptr;
    bool det = detached_;
    pthread_mutex_unlock(&mu_);
    if (det) { if (rs) rs->Release(); return AD_ERR_OBJECTNOTSET_; }
    if (rs) {
        HRESULT hr = rs->field_put_value(this, v);
        rs->Release();
        return hr;
    }
    VARIANT cp;
    HRESULT hr = safe_copy_variant_ind(&v, &cp);
    if (hr < 0) return hr;
    VarBox nb = adopt_var(cp), old;
    pthread_mutex_lock(&mu_); old = std::move(value_); value_ = std::move(nb); pthread_mutex_unlock(&mu_);
    return S_OK;
}
void ADOFieldsObj::lazy_load_columns()
{
    pthread_mutex_lock(&mu_);
    ADORecordsetObj *rs = (rs_ && rs_->try_addref()) ? rs_ : nullptr;
    pthread_mutex_unlock(&mu_);
    if (rs) {
        rs->ensure_columns_loaded();
        rs->Release();
    }
}

class ADOParameterObj final : public tt::Com<ADOParameterObj, _Parameter_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string name_;
    VarBox value_;
    LONG type_ = 0;
    LONG dir_ = 1; /* adParamInput */
    BYTE precision_ = 0;
    BYTE scale_ = 0;
    ADO_LONGPTR_ size_ = 0;
    LONG attrs_ = 0;
public:
    ~ADOParameterObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ || *riid == IID__Parameter_) {
            AddRef(); *out = static_cast<_Parameter_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Parameter_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Parameter_, kADOParameterTable)

    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_Name(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string u = name_; pthread_mutex_unlock(&mu_); return copy_bstr_out(u, s); }
    HRESULT WINAPI put_Name(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); name_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Value(VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(v);
        pthread_mutex_lock(&mu_); VarBox b = value_; pthread_mutex_unlock(&mu_);
        return b ? tt_VariantCopy(v, &b->v) : S_OK;
    }
    HRESULT WINAPI put_Value(VARIANT v) override
    {
        VARIANT cp;
        HRESULT hr = safe_copy_variant_ind(&v, &cp);
        if (hr < 0) return hr;
        VarBox nb = adopt_var(cp), old;
        pthread_mutex_lock(&mu_); old = std::move(value_); value_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Type(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, type_); return S_OK; }
    HRESULT WINAPI put_Type(LONG t) override { pthread_mutex_lock(&mu_); type_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_Direction(LONG d) override { pthread_mutex_lock(&mu_); dir_ = d; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Direction(LONG *d) override { if (!d || !tt_mem_writable(d, sizeof(LONG))) return E_POINTER; *d = tt::locked_copy(mu_, dir_); return S_OK; }
    HRESULT WINAPI put_Precision(BYTE p) override { pthread_mutex_lock(&mu_); precision_ = p; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Precision(BYTE *p) override { if (!p || !tt_mem_writable(p, sizeof(BYTE))) return E_POINTER; *p = tt::locked_copy(mu_, precision_); return S_OK; }
    HRESULT WINAPI put_NumericScale(BYTE s) override { pthread_mutex_lock(&mu_); scale_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_NumericScale(BYTE *s) override { if (!s || !tt_mem_writable(s, sizeof(BYTE))) return E_POINTER; *s = tt::locked_copy(mu_, scale_); return S_OK; }
    HRESULT WINAPI put_Size(ADO_LONGPTR_ s) override { pthread_mutex_lock(&mu_); size_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Size(ADO_LONGPTR_ *s) override { if (!s || !tt_mem_writable(s, sizeof(ADO_LONGPTR_))) return E_POINTER; *s = tt::locked_copy(mu_, size_); return S_OK; }
    HRESULT WINAPI AppendChunk(VARIANT v) override { return put_Value(v); }
    HRESULT WINAPI get_Attributes(LONG *a) override { if (!a || !tt_mem_writable(a, sizeof(LONG))) return E_POINTER; *a = tt::locked_copy(mu_, attrs_); return S_OK; }
    HRESULT WINAPI put_Attributes(LONG a) override { pthread_mutex_lock(&mu_); attrs_ = a; pthread_mutex_unlock(&mu_); return S_OK; }
};

class ADOConnectionObj final : public tt::Com<ADOConnectionObj, _Connection_> {
    struct UnkBox {
        LONG refs = 1;
        tt::IUnknown *p = nullptr;
        explicit UnkBox(tt::IUnknown *u) : p(u) {}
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
    class ConstructionTearOff final : public ADOConnectionConstruction15_ {
        ADOConnectionObj *owner_;
    public:
        explicit ConstructionTearOff(ADOConnectionObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI get_DSO(tt::IUnknown **ppDSO) override
        {
            if (!ppDSO || !tt_mem_writable(ppDSO, sizeof(void *))) return E_POINTER;
            *ppDSO = nullptr;
            UnkBox *snap = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            snap = owner_->dso_;
            if (snap) snap->pin();
            pthread_mutex_unlock(&owner_->mu_);
            if (snap) {
                tt::UnwindUndo su(snap, [](void *p) { static_cast<UnkBox *>(p)->unpin(); });
                if (snap->p) { { tt::AppCall app; snap->p->AddRef(); } *ppDSO = snap->p; }
                su.end();
                snap->unpin();
            }
            return S_OK;
        }
        HRESULT WINAPI get_Session(tt::IUnknown **ppSession) override
        {
            if (!ppSession || !tt_mem_writable(ppSession, sizeof(void *))) return E_POINTER;
            *ppSession = nullptr;
            UnkBox *snap = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            snap = owner_->session_;
            if (snap) snap->pin();
            pthread_mutex_unlock(&owner_->mu_);
            if (snap) {
                tt::UnwindUndo su(snap, [](void *p) { static_cast<UnkBox *>(p)->unpin(); });
                if (snap->p) { { tt::AppCall app; snap->p->AddRef(); } *ppSession = snap->p; }
                su.end();
                snap->unpin();
            }
            return S_OK;
        }
        HRESULT WINAPI WrapDSOandSession(tt::IUnknown *pDSO, tt::IUnknown *pSession) override
        {
            if (pDSO && !tt_probe_com_slots(pDSO, {})) return E_INVALIDARG;
            if (pSession && !tt_probe_com_slots(pSession, {})) return E_INVALIDARG;
            UnkBox *nd = nullptr, *ns = nullptr;
            tt::UnwindUndo nd_undo(nullptr, [](void *p) { if (p) static_cast<UnkBox *>(p)->unpin(); });
            tt::UnwindUndo ns_undo(nullptr, [](void *p) { if (p) static_cast<UnkBox *>(p)->unpin(); });
            if (pDSO) {
                { tt::AppCall app; pDSO->AddRef(); }
                nd = new (std::nothrow) UnkBox(pDSO);
                if (!nd) { tt::com_release_safe(pDSO); return E_OUTOFMEMORY; }
                nd_undo.held(nd);
            }
            if (pSession) {
                { tt::AppCall app; pSession->AddRef(); }
                ns = new (std::nothrow) UnkBox(pSession);
                if (!ns) { tt::com_release_safe(pSession); nd_undo.end(); if (nd) nd->unpin(); return E_OUTOFMEMORY; }
                ns_undo.held(ns);
            }
            if (pSession) {
                IUnknown *tmp = nullptr;
                HRESULT qhr;
                { tt::AppCall app; qhr = pSession->QueryInterface(IID_ISessionProperties_, (void **)&tmp); }
                if (qhr == S_OK && tmp) tt::com_release_safe(tmp);
                tmp = nullptr;
                { tt::AppCall app; qhr = pSession->QueryInterface(IID_IBindResource_, (void **)&tmp); }
                if (qhr == S_OK && tmp) tt::com_release_safe(tmp);
                tmp = nullptr;
                { tt::AppCall app; qhr = pSession->QueryInterface(IID_ICreateRow_, (void **)&tmp); }
                if (qhr == S_OK && tmp) tt::com_release_safe(tmp);
            }
            if (pDSO) {
                LONG timeout = 15;
                pthread_mutex_lock(&owner_->mu_);
                timeout = owner_->conn_timeout_;
                pthread_mutex_unlock(&owner_->mu_);
                IDBProperties_ *dbp = qi_guest<IDBProperties_>(pDSO, IID_IDBProperties_, {3, 5});
                if (dbp) {
                    tt::UnwindUndo dbp_undo(dbp, [](void *p) { tt::com_release_safe(static_cast<IDBProperties_ *>(p)); });
                    DWORD pid = 2 /* DBPROP_MSDS_DBINIT_DATAPROVIDER */;
                    DBPROPIDSET_ idset{};
                    idset.rgPropertyIDs = &pid;
                    idset.cPropertyIDs = 1;
                    idset.guidPropertySet = DBPROPSET_MSDSDBINIT_;
                    ULONG nsets = 0;
                    DBPROPSET_ *sets = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = dbp->GetProperties(1, &idset, &nsets, (void **)&sets); }
                    if (ghr >= 0 && sets && nsets <= 1024 && tt_mem_readable(sets, nsets * sizeof(DBPROPSET_))) {
                        for (ULONG i = 0; i < nsets; i++) {
                            DBPROPSET_ ps{};
                            memcpy(&ps, &sets[i], sizeof(ps));
                            if (ps.rgProperties && ps.cProperties <= 4096 &&
                                (ps.cProperties == 0 || tt_mem_writable(ps.rgProperties, ps.cProperties * sizeof(DBPROP_)))) {
                                for (ULONG j = 0; j < ps.cProperties; j++)
                                    tt_VariantClear(&ps.rgProperties[j].vValue);
                                tt_CoTaskMemFree(ps.rgProperties);
                            }
                        }
                        tt_CoTaskMemFree(sets);
                    }
                    DBPROP_ props[2] = {};
                    props[0].dwPropertyID = 0x42 /* DBPROP_INIT_TIMEOUT */;
                    props[0].dwOptions = 1 /* DBPROPOPTIONS_OPTIONAL */;
                    tt_VariantInit(&props[0].vValue);
                    props[0].vValue.vt = VT_I4;
                    props[0].vValue.lVal = timeout;
                    props[1].dwPropertyID = 0xf8 /* DBPROP_INIT_OLEDBSERVICES */;
                    props[1].dwOptions = 0 /* DBPROPOPTIONS_REQUIRED */;
                    tt_VariantInit(&props[1].vValue);
                    props[1].vValue.vt = VT_I4;
                    props[1].vValue.lVal = (LONG)(0xFFFFFFFFu & ~0x4u); /* DBPROPVAL_OS_ENABLEALL & ~DBPROPVAL_OS_CLIENTCURSOR */
                    DBPROPSET_ pset{};
                    pset.rgProperties = props;
                    pset.cProperties = 2;
                    pset.guidPropertySet = DBPROPSET_DBINIT_;
                    { tt::AppCall app; dbp->SetProperties(1, &pset); }
                    dbp_undo.end();
                    tt::com_release_safe(dbp);
                }
            }
            UnkBox *old_d = nullptr, *old_s = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            ns_undo.end();
            nd_undo.end();
            old_d = owner_->dso_;
            old_s = owner_->session_;
            owner_->dso_ = nd;
            owner_->session_ = ns;
            owner_->state_ = 1; /* adStateOpen */
            pthread_mutex_unlock(&owner_->mu_);
            if (old_d) old_d->unpin();
            if (old_s) old_s->unpin();
            return S_OK;
        }
    };

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string conn_str_;
    bool conn_str_set_ = false;
    std::u16string default_db_;
    std::u16string provider_ = u"MSDASQL";

    static void extract_provider_from_cs(const std::u16string &cs, std::u16string *prov)
    {
        size_t pos = 0;
        while (pos < cs.size()) {
            size_t semi = cs.find(u';', pos);
            std::u16string part = (semi == std::u16string::npos) ? cs.substr(pos) : cs.substr(pos, semi - pos);
            size_t eq = part.find(u'=');
            if (eq != std::u16string::npos) {
                std::u16string k = part.substr(0, eq);
                std::u16string v = part.substr(eq + 1);
                while (!k.empty() && (k.front() == u' ' || k.front() == u'\t')) k.erase(k.begin());
                while (!k.empty() && (k.back() == u' ' || k.back() == u'\t')) k.pop_back();
                while (!v.empty() && (v.front() == u' ' || v.front() == u'\t')) v.erase(v.begin());
                while (!v.empty() && (v.back() == u' ' || v.back() == u'\t')) v.pop_back();
                if (ascii_ieq_cstr(k, "Provider") && !v.empty()) {
                    *prov = std::move(v);
                    return;
                }
            }
            if (semi == std::u16string::npos) break;
            pos = semi + 1;
        }
    }
    LONG cmd_timeout_ = 30;
    LONG conn_timeout_ = 15;
    LONG iso_level_ = 4096; /* adXactReadCommitted */
    LONG attrs_ = 0;
    LONG cursor_loc_ = 2;
    LONG mode_ = 0;
    LONG state_ = 0; /* adStateClosed */
    LONG tx_level_ = 0;
    UnkBox *dso_ = nullptr, *session_ = nullptr;
    ConstructionTearOff constr_{ this };
    SingleCPCTearOff<ADOConnectionObj> cpc_{ this, DIID_ConnectionEvents_, &IID_ConnectionEventsVt_ };
    SimpleSupportErrorInfoTearOff<ADOConnectionObj> sei_{ this };
public:
    ~ADOConnectionObj()
    {
        if (dso_) { dso_->unpin(); dso_ = nullptr; }
        if (session_) { session_->unpin(); session_ = nullptr; }
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ ||
            *riid == IID_Connection15_ || *riid == IID__Connection_) {
            AddRef(); *out = static_cast<_Connection_ *>(this); return S_OK;
        }
        if (*riid == IID_ADOConnectionConstruction15_ || *riid == IID_ADOConnectionConstruction_) {
            AddRef(); *out = static_cast<ADOConnectionConstruction15_ *>(&constr_); return S_OK;
        }
        if (*riid == IID_IConnectionPointContainer_) {
            AddRef(); *out = static_cast<IConnectionPointContainer_ *>(&cpc_); return S_OK;
        }
        if (*riid == IID_ISupportErrorInfo_) {
            AddRef(); *out = static_cast<ISupportErrorInfo_ *>(&sei_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Connection_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Connection_, kADOConnectionTable)

    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_ConnectionString(BSTR *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool set = conn_str_set_;
        std::u16string u = conn_str_;
        pthread_mutex_unlock(&mu_);
        if (!set) { *s = nullptr; return S_OK; }
        return copy_bstr_out(u, s);
    }
    HRESULT WINAPI put_ConnectionString(BSTR s) override
    {
        if (!s) {
            pthread_mutex_lock(&mu_);
            conn_str_.clear();
            conn_str_set_ = false;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        conn_str_ = u;
        conn_str_set_ = !u.empty();
        extract_provider_from_cs(u, &provider_);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_CommandTimeout(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, cmd_timeout_); return S_OK; }
    HRESULT WINAPI put_CommandTimeout(LONG t) override { pthread_mutex_lock(&mu_); cmd_timeout_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ConnectionTimeout(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, conn_timeout_); return S_OK; }
    HRESULT WINAPI put_ConnectionTimeout(LONG t) override { pthread_mutex_lock(&mu_); conn_timeout_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Version(BSTR *s) override { return copy_bstr_out(u"6.1", s); }
    HRESULT WINAPI Close() override
    {
        UnkBox *old_d = nullptr, *old_s = nullptr;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        state_ = 0;
        tx_level_ = 0;
        old_d = dso_; dso_ = nullptr;
        old_s = session_; session_ = nullptr;
        pthread_mutex_unlock(&mu_);
        if (old_d) old_d->unpin();
        if (old_s) old_s->unpin();
        return S_OK;
    }
    HRESULT WINAPI Execute(BSTR, VARIANT *ra, LONG, _Recordset_ **rs) override
    {
        if (ra && !tt_mem_writable(ra, sizeof(VARIANT))) return E_POINTER;
        if (rs && !tt_mem_writable(rs, sizeof(_Recordset_ *))) return E_POINTER;
        if (rs) {
            auto *o = new (std::nothrow) ADORecordsetObj();
            if (!o) { *rs = nullptr; return E_OUTOFMEMORY; }
            *rs = o;
        }
        if (ra) { tt_VariantInit(ra); ra->vt = VT_I4; ra->lVal = 0; }
        return S_OK;
    }
    HRESULT WINAPI BeginTrans(LONG *lvl) override
    {
        if (lvl && !tt_mem_writable(lvl, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        LONG cur = ++tx_level_;
        pthread_mutex_unlock(&mu_);
        if (lvl) *lvl = cur;
        return S_OK;
    }
    HRESULT WINAPI CommitTrans() override
    {
        pthread_mutex_lock(&mu_);
        if (tx_level_ > 0) tx_level_--;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RollbackTrans() override
    {
        pthread_mutex_lock(&mu_);
        if (tx_level_ > 0) tx_level_--;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Open(BSTR conn, BSTR, BSTR, LONG) override
    {
        std::u16string u;
        if (!safe_read_wstr(conn, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (state_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTOPEN_; }
        if (!u.empty()) {
            conn_str_ = u;
            conn_str_set_ = true;
            extract_provider_from_cs(u, &provider_);
        }
        if (conn_str_set_ && !conn_str_.empty() && conn_str_.back() != u';')
            conn_str_.push_back(u';');
        bool has_dsn = conn_str_.find(u"Data Source=") != std::u16string::npos ||
                       conn_str_.find(u"DSN=") != std::u16string::npos ||
                       conn_str_.find(u"data source=") != std::u16string::npos;
        if (has_dsn) {
            pthread_mutex_unlock(&mu_);
            return E_FAIL;
        }
        state_ = 1; /* adStateOpen */
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Errors(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *e = new (std::nothrow) ADOErrorsObj();
        if (!e) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<IUnknown *>(e);
        return S_OK;
    }
    HRESULT WINAPI get_DefaultDatabase(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string u = default_db_; pthread_mutex_unlock(&mu_); return copy_bstr_out(u, s); }
    HRESULT WINAPI put_DefaultDatabase(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); default_db_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_IsolationLevel(LONG *l) override { if (!l || !tt_mem_writable(l, sizeof(LONG))) return E_POINTER; *l = tt::locked_copy(mu_, iso_level_); return S_OK; }
    HRESULT WINAPI put_IsolationLevel(LONG l) override { pthread_mutex_lock(&mu_); iso_level_ = l; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Attributes(LONG *a) override { if (!a || !tt_mem_writable(a, sizeof(LONG))) return E_POINTER; *a = tt::locked_copy(mu_, attrs_); return S_OK; }
    HRESULT WINAPI put_Attributes(LONG a) override { pthread_mutex_lock(&mu_); attrs_ = a; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_CursorLocation(LONG *l) override { if (!l || !tt_mem_writable(l, sizeof(LONG))) return E_POINTER; *l = tt::locked_copy(mu_, cursor_loc_); return S_OK; }
    HRESULT WINAPI put_CursorLocation(LONG l) override { pthread_mutex_lock(&mu_); cursor_loc_ = l; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Mode(LONG *m) override { if (!m || !tt_mem_writable(m, sizeof(LONG))) return E_POINTER; *m = tt::locked_copy(mu_, mode_); return S_OK; }
    HRESULT WINAPI put_Mode(LONG m) override { pthread_mutex_lock(&mu_); mode_ = m; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Provider(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string u = provider_; pthread_mutex_unlock(&mu_); return copy_bstr_out(u, s); }
    HRESULT WINAPI put_Provider(BSTR s) override
    {
        if (!s) return AD_ERR_INVALIDARG_;
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        provider_ = std::move(u);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_State(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = tt::locked_copy(mu_, state_); return S_OK; }
    HRESULT WINAPI OpenSchema(LONG, VARIANT, VARIANT, _Recordset_ **rs) override
    {
        if (!rs || !tt_mem_writable(rs, sizeof(_Recordset_ *))) return E_POINTER;
        auto *o = new (std::nothrow) ADORecordsetObj();
        if (!o) { *rs = nullptr; return E_OUTOFMEMORY; }
        *rs = o;
        return S_OK;
    }
    HRESULT WINAPI Cancel() override { return S_OK; }
};

struct ADOCommandConstruction_ : tt::IUnknown {
    virtual HRESULT WINAPI get_OLEDBCommand(tt::IUnknown **ppOLEDBCommand) = 0;
    virtual HRESULT WINAPI put_OLEDBCommand(tt::IUnknown *pOLEDBCommand) = 0;
};

class ADOCommandObj final : public tt::Com<ADOCommandObj, _Command_> {
    struct ConstructionTearOff final : ADOCommandConstruction_ {
        ADOCommandObj *owner;
        explicit ConstructionTearOff(ADOCommandObj *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI get_OLEDBCommand(tt::IUnknown **o) override {
            if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
            pthread_mutex_lock(&owner->mu_); ComBox<IUnknown> b = owner->oledb_cmd_; pthread_mutex_unlock(&owner->mu_);
            ComBoxPin b_pin(std::move(b));
            if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
            *o = b_pin.ptr();
            return S_OK;
        }
        HRESULT WINAPI put_OLEDBCommand(tt::IUnknown *p) override {
            if (p && !tt_probe_com_slots(p, {})) return E_INVALIDARG;
            if (p) { tt::AppCall app; p->AddRef(); }
            ComBox<IUnknown> nb = adopt_com(p), old;
            if (p && !nb) return E_OUTOFMEMORY;
            pthread_mutex_lock(&owner->mu_); old = std::move(owner->oledb_cmd_); owner->oledb_cmd_ = std::move(nb); pthread_mutex_unlock(&owner->mu_);
            return S_OK;
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<_Connection_> active_conn_;
    ComBox<IUnknown> cmd_stream_;
    ComBox<IUnknown> oledb_cmd_;
    std::u16string text_;
    bool text_set_ = false;
    std::u16string name_;
    std::u16string dialect_;
    LONG timeout_ = 30;
    LONG cmd_type_ = 8; /* adCmdUnknown */
    VARIANT_BOOL prepared_ = VARIANT_FALSE;
    VARIANT_BOOL named_params_ = VARIANT_FALSE;
    ComBox<ADOParametersObj> params_;
    ConstructionTearOff construction_to_{ this };
public:
    ~ADOCommandObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ ||
            *riid == IID_Command15_ || *riid == IID_Command25_ || *riid == IID__Command_) {
            AddRef(); *out = static_cast<_Command_ *>(this); return S_OK;
        }
        if (*riid == IID_ADOCommandConstruction_) {
            AddRef(); *out = static_cast<ADOCommandConstruction_ *>(&construction_to_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Command_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Command_, kADOCommandTable)

    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_ActiveConnection(_Connection_ **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(_Connection_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<_Connection_> b = active_conn_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *o = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI putref_ActiveConnection(_Connection_ *o) override
    {
        if (o && !tt_probe_com_slots(o, {})) return E_INVALIDARG;
        if (o) { tt::AppCall app; o->AddRef(); }
        ComBox<_Connection_> nb = adopt_com(o), old;
        if (o && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_ActiveConnection(VARIANT v) override
    {
        VARIANT owned;
        HRESULT hr = safe_copy_variant_ind(&v, &owned);
        if (hr < 0) return hr;
        if (owned.vt == VT_EMPTY || owned.vt == VT_NULL) {
            ComBox<_Connection_> old;
            pthread_mutex_lock(&mu_); old = std::move(active_conn_); pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (owned.vt == VT_DISPATCH || owned.vt == VT_UNKNOWN) {
            IUnknown *u = (owned.vt == VT_DISPATCH) ? static_cast<IUnknown *>(owned.pdispVal) : owned.punkVal;
            if (!u) {
                ComBox<_Connection_> old;
                pthread_mutex_lock(&mu_); old = std::move(active_conn_); pthread_mutex_unlock(&mu_);
                tt_VariantClear(&owned);
                return S_OK;
            }
            _Connection_ *c = nullptr;
            {
                tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
                { tt::AppCall app; hr = u->QueryInterface(IID__Connection_, (void **)&c); }
                u_undo.end();
                tt_VariantClear(&owned);
            }
            if (hr < 0 || !c) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_slots(c, {})) { tt::com_release_safe(c); return E_INVALIDARG; }
            ComBox<_Connection_> nb = adopt_com(c), old;
            if (!nb) return E_OUTOFMEMORY;
            pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (owned.vt == VT_BSTR) {
            auto *conn = new (std::nothrow) ADOConnectionObj();
            if (!conn) { tt_VariantClear(&owned); return E_OUTOFMEMORY; }
            hr = conn->put_ConnectionString(owned.bstrVal);
            tt_VariantClear(&owned);
            if (hr < 0) { conn->Release(); return hr; }
            ComBox<_Connection_> nb = adopt_com(static_cast<_Connection_ *>(conn)), old;
            pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        tt_VariantClear(&owned);
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_CommandText(BSTR *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool set = text_set_;
        std::u16string u = text_;
        pthread_mutex_unlock(&mu_);
        if (!set) { *s = nullptr; return S_OK; }
        return copy_bstr_out(u, s);
    }
    HRESULT WINAPI put_CommandText(BSTR s) override
    {
        if (!s) {
            pthread_mutex_lock(&mu_);
            text_.clear();
            text_set_ = false;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        text_ = std::move(u);
        text_set_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_CommandTimeout(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, timeout_); return S_OK; }
    HRESULT WINAPI put_CommandTimeout(LONG t) override { pthread_mutex_lock(&mu_); timeout_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Prepared(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(mu_, prepared_); return S_OK; }
    HRESULT WINAPI put_Prepared(VARIANT_BOOL p) override { pthread_mutex_lock(&mu_); prepared_ = p ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Execute(VARIANT *ra, VARIANT *, LONG, _Recordset_ **rs) override
    {
        if (ra && !tt_mem_writable(ra, sizeof(VARIANT))) return E_POINTER;
        if (rs && !tt_mem_writable(rs, sizeof(_Recordset_ *))) return E_POINTER;
        if (rs) {
            auto *o = new (std::nothrow) ADORecordsetObj();
            if (!o) { *rs = nullptr; return E_OUTOFMEMORY; }
            *rs = o;
        }
        if (ra) { tt_VariantInit(ra); ra->vt = VT_I4; ra->lVal = 0; }
        return S_OK;
    }
    HRESULT WINAPI CreateParameter(BSTR name, LONG type, LONG dir, ADO_LONGPTR_ size,
                                   VARIANT value, _Parameter_ **param) override
    {
        if (!param || !tt_mem_writable(param, sizeof(_Parameter_ *))) return E_POINTER;
        *param = nullptr;
        auto *p = new (std::nothrow) ADOParameterObj();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = S_OK;
        if (name) {
            hr = p->put_Name(name);
            if (hr < 0) { p->Release(); return hr; }
        }
        p->put_Type(type);
        p->put_Direction(dir);
        p->put_Size(size);
        if (value.vt != VT_EMPTY && value.vt != VT_ERROR) {
            hr = p->put_Value(value);
            if (hr < 0) { p->Release(); return hr; }
        }
        *param = p;
        return S_OK;
    }
    HRESULT WINAPI get_Parameters(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ComBox<ADOParametersObj> cur = params_;
        pthread_mutex_unlock(&mu_);
        if (!cur || !cur->ptr) {
            auto *np = new (std::nothrow) ADOParametersObj();
            if (!np) { *o = nullptr; return E_OUTOFMEMORY; }
            ComBox<ADOParametersObj> box = adopt_com(np);
            pthread_mutex_lock(&mu_);
            if (!params_) params_ = box;
            cur = params_;
            pthread_mutex_unlock(&mu_);
        }
        cur->ptr->AddRef();
        *o = static_cast<Parameters_ *>(cur->ptr);
        return S_OK;
    }
    HRESULT WINAPI put_CommandType(LONG t) override
    {
        if (t != -1 && t != 1 && t != 2 && t != 4 && t != 8 && t != 256 && t != 512) return AD_ERR_INVALIDARG_;
        pthread_mutex_lock(&mu_); cmd_type_ = t; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_CommandType(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = tt::locked_copy(mu_, cmd_type_); return S_OK; }
    HRESULT WINAPI get_Name(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string u = name_; pthread_mutex_unlock(&mu_); return copy_bstr_out(u, s); }
    HRESULT WINAPI put_Name(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); name_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_State(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = 0; return S_OK; }
    HRESULT WINAPI Cancel() override { return S_OK; }
    HRESULT WINAPI putref_CommandStream(IUnknown *s) override
    {
        if (s && !tt_probe_com_slots(s, {})) return E_INVALIDARG;
        if (s) { tt::AppCall app; s->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(s), old;
        if (s && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(cmd_stream_); cmd_stream_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_CommandStream(VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(v);
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = cmd_stream_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { { tt::AppCall app; b_pin.ptr()->AddRef(); } v->vt = VT_UNKNOWN; v->punkVal = b_pin.ptr(); }
        return S_OK;
    }
    HRESULT WINAPI put_Dialect(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); dialect_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Dialect(BSTR *s) override { pthread_mutex_lock(&mu_); std::u16string u = dialect_; pthread_mutex_unlock(&mu_); return copy_bstr_out(u, s); }
    HRESULT WINAPI put_NamedParameters(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); named_params_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_NamedParameters(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, named_params_); return S_OK; }
};

class ADORecordObj final : public tt::Com<ADORecordObj, _Record_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG state_ = 0;
    LONG mode_ = 0;
    VarBox active_conn_;
    VarBox source_;
    ComBox<ADOFieldsObj> fields_;
public:
    ~ADORecordObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__ADO_ || *riid == IID__Record_) {
            AddRef(); *out = static_cast<_Record_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Record_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Record_, kADORecordTable)

    HRESULT WINAPI get_Properties(IUnknown **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
        auto *p = new (std::nothrow) ADOPropertiesObj();
        if (!p) { *o = nullptr; return E_OUTOFMEMORY; }
        *o = static_cast<Properties_ *>(p);
        return S_OK;
    }
    HRESULT WINAPI get_ActiveConnection(VARIANT *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(c);
        pthread_mutex_lock(&mu_); VarBox b = active_conn_; pthread_mutex_unlock(&mu_);
        return b ? tt_VariantCopy(c, &b->v) : S_OK;
    }
    HRESULT WINAPI put_ActiveConnection(BSTR s) override
    {
        std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = alloc_bstr(u);
        if (!v.bstrVal) return E_OUTOFMEMORY;
        VarBox nb = adopt_var(v), old;
        pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI putref_ActiveConnection(_Connection_ *c) override
    {
        if (c && !tt_probe_com_slots(c, {})) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (c) { { tt::AppCall app; c->AddRef(); } v.vt = VT_DISPATCH; v.pdispVal = c; }
        VarBox nb = adopt_var(v), old;
        if (!nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(active_conn_); active_conn_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_State(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER; *s = tt::locked_copy(mu_, state_); return S_OK; }
    HRESULT WINAPI get_Source(VARIANT *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(s);
        pthread_mutex_lock(&mu_); VarBox b = source_; pthread_mutex_unlock(&mu_);
        return b ? tt_VariantCopy(s, &b->v) : S_OK;
    }
    HRESULT WINAPI put_Source(BSTR s) override
    {
        std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = alloc_bstr(u);
        if (!v.bstrVal) return E_OUTOFMEMORY;
        VarBox nb = adopt_var(v), old;
        pthread_mutex_lock(&mu_); old = std::move(source_); source_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI putref_Source(IDispatch *s) override
    {
        if (s && !tt_probe_com_slots(s, {})) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (s) { { tt::AppCall app; s->AddRef(); } v.vt = VT_DISPATCH; v.pdispVal = s; }
        VarBox nb = adopt_var(v), old;
        if (!nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(source_); source_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Mode(LONG *m) override { if (!m || !tt_mem_writable(m, sizeof(LONG))) return E_POINTER; *m = tt::locked_copy(mu_, mode_); return S_OK; }
    HRESULT WINAPI put_Mode(LONG m) override { pthread_mutex_lock(&mu_); mode_ = m; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ParentURL(BSTR *s) override { return copy_bstr_out(u"", s); }
    HRESULT WINAPI MoveRecord(BSTR, BSTR, BSTR, BSTR, LONG, VARIANT_BOOL, BSTR *out) override { return out ? copy_bstr_out(u"", out) : S_OK; }
    HRESULT WINAPI CopyRecord(BSTR, BSTR, BSTR, BSTR, LONG, VARIANT_BOOL, BSTR *out) override { return out ? copy_bstr_out(u"", out) : S_OK; }
    HRESULT WINAPI DeleteRecord(BSTR, VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI Open(VARIANT, VARIANT, LONG mode, LONG, LONG, BSTR, BSTR) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTOPEN_; }
        mode_ = mode;
        state_ = 1;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Close() override { pthread_mutex_lock(&mu_); state_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Fields(IUnknown **f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(void *))) return E_POINTER;
        *f = nullptr;
        ComBox<ADOFieldsObj> cur;
        pthread_mutex_lock(&mu_);
        cur = fields_;
        pthread_mutex_unlock(&mu_);
        if (!cur || !cur->ptr) {
            auto *nf = new (std::nothrow) ADOFieldsObj();
            if (!nf) return E_OUTOFMEMORY;
            ComBox<ADOFieldsObj> nb = adopt_com(nf);
            pthread_mutex_lock(&mu_);
            if (!fields_ || !fields_->ptr) fields_ = nb;
            cur = fields_;
            pthread_mutex_unlock(&mu_);
        }
        cur->ptr->AddRef();
        *f = static_cast<Fields_ *>(cur->ptr);
        return S_OK;
    }
    HRESULT WINAPI get_RecordType(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = 0; return S_OK; }
    HRESULT WINAPI GetChildren(_Recordset_ **rs) override
    {
        if (!rs || !tt_mem_writable(rs, sizeof(_Recordset_ *))) return E_POINTER;
        auto *o = new (std::nothrow) ADORecordsetObj();
        if (!o) { *rs = nullptr; return E_OUTOFMEMORY; }
        *rs = o;
        return S_OK;
    }
    HRESULT WINAPI Cancel() override { return S_OK; }
};

class ADOStreamObj final : public tt::Com<ADOStreamObj, _Stream_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> buf_;
    size_t pos_ = 0;
    LONG state_ = 0;      /* adStateClosed=0, adStateOpen=1 */
    LONG type_ = 2;       /* adTypeBinary=1, adTypeText=2 */
    LONG line_sep_ = -1;  /* adCRLF=-1, adLF=10, adCR=13 */
    LONG mode_ = 0;       /* adModeUnknown */
    std::u16string charset_ = u"Unicode";

    bool is_utf8() const { return ascii_ieq_cstr(charset_, "utf-8") || ascii_ieq_cstr(charset_, "utf8"); }
    bool is_ascii() const { return ascii_ieq_cstr(charset_, "ascii") || ascii_ieq_cstr(charset_, "iso-8859-1") || ascii_ieq_cstr(charset_, "us-ascii"); }

    static HRESULT make_byte_safearray(const uint8_t *data, size_t len, VARIANT *out)
    {
        typedef SAFEARRAY *(WINAPI *fn_create_vec)(VARTYPE, LONG, ULONG);
        typedef HRESULT (WINAPI *fn_access)(SAFEARRAY *, void **);
        typedef HRESULT (WINAPI *fn_unaccess)(SAFEARRAY *);
        typedef HRESULT (WINAPI *fn_destroy)(SAFEARRAY *);
        auto create_vec = lookup_fn<fn_create_vec>("oleaut32", "SafeArrayCreateVector");
        auto access = lookup_fn<fn_access>("oleaut32", "SafeArrayAccessData");
        auto unaccess = lookup_fn<fn_unaccess>("oleaut32", "SafeArrayUnaccessData");
        auto destroy = lookup_fn<fn_destroy>("oleaut32", "SafeArrayDestroy");
        if (!create_vec || !access || !unaccess || !destroy) return E_UNEXPECTED_;
        if (len > 0x7FFFFFFFu) return E_OUTOFMEMORY;
        SAFEARRAY *psa = create_vec(VT_UI1, 0, (ULONG)len);
        if (!psa) return E_OUTOFMEMORY;
        if (len > 0) {
            void *pv = nullptr;
            HRESULT hr = access(psa, &pv);
            if (hr < 0) { destroy(psa); return hr; }
            memcpy(pv, data, len);
            unaccess(psa);
        }
        out->vt = (VARTYPE)(VT_ARRAY | VT_UI1);
        out->parray = psa;
        return S_OK;
    }

public:
    ~ADOStreamObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID__Stream_) {
            AddRef(); *out = static_cast<_Stream_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<_Stream_ *>(this), *riid, out);
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    TT_DISPATCH_BY_NAME(_Stream_, kStreamTable)

    HRESULT WINAPI get_Size(ADO_LONGPTR_ *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof(ADO_LONGPTR_))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        ADO_LONGPTR_ sz = (ADO_LONGPTR_)buf_.size();
        pthread_mutex_unlock(&mu_);
        *size = sz;
        return S_OK;
    }
    HRESULT WINAPI get_EOS(VARIANT_BOOL *eos) override
    {
        if (!eos || !tt_mem_writable(eos, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        VARIANT_BOOL v = (pos_ >= buf_.size()) ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        *eos = v;
        return S_OK;
    }
    HRESULT WINAPI get_Position(ADO_LONGPTR_ *position) override
    {
        if (!position || !tt_mem_writable(position, sizeof(ADO_LONGPTR_))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        ADO_LONGPTR_ p = (ADO_LONGPTR_)pos_;
        pthread_mutex_unlock(&mu_);
        *position = p;
        return S_OK;
    }
    HRESULT WINAPI put_Position(ADO_LONGPTR_ position) override
    {
        if (position < 0 || (size_t)position > kMaxStreamBytes) return AD_ERR_INVALIDARG_;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if ((size_t)position > buf_.size()) {
            LONG t = type_;
            pthread_mutex_unlock(&mu_);
            return t == 2 ? AD_ERR_ILLEGALOPERATION_ : AD_ERR_INVALIDARG_;
        }
        pos_ = (size_t)position;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Type(LONG *type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(LONG))) return E_POINTER;
        *type = tt::locked_copy(mu_, type_); return S_OK;
    }
    HRESULT WINAPI put_Type(LONG type) override
    {
        if (type != 1 && type != 2) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (state_ != 0 && pos_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        type_ = type;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_LineSeparator(LONG *sep) override
    {
        if (!sep || !tt_mem_writable(sep, sizeof(LONG))) return E_POINTER;
        *sep = tt::locked_copy(mu_, line_sep_); return S_OK;
    }
    HRESULT WINAPI put_LineSeparator(LONG sep) override
    {
        if (sep != -1 && sep != 10 && sep != 13) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); line_sep_ = sep; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI get_State(LONG *state) override
    {
        if (!state || !tt_mem_writable(state, sizeof(LONG))) return E_POINTER;
        *state = tt::locked_copy(mu_, state_); return S_OK;
    }
    HRESULT WINAPI get_Mode(LONG *mode) override
    {
        if (!mode || !tt_mem_writable(mode, sizeof(LONG))) return E_POINTER;
        *mode = tt::locked_copy(mu_, mode_); return S_OK;
    }
    HRESULT WINAPI put_Mode(LONG mode) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTOPEN_; }
        mode_ = mode;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Charset(BSTR *charset) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = charset_; pthread_mutex_unlock(&mu_);
        return copy_bstr_out(s, charset);
    }
    HRESULT WINAPI put_Charset(BSTR charset) override
    {
        std::u16string s;
        if (!safe_read_wstr(charset, &s, false) || s.empty()) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (state_ != 0 && pos_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        charset_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Read(LONG num_bytes, VARIANT *val) override
    {
        if (!val || !tt_mem_writable(val, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(val);
        if (num_bytes < -1) return E_INVALIDARG;
        std::vector<uint8_t> chunk;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (type_ != 1) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        if (pos_ >= buf_.size() || num_bytes == 0) {
            pthread_mutex_unlock(&mu_);
            val->vt = VT_NULL;
            return S_OK;
        }
        size_t avail = buf_.size() - pos_;
        size_t want = (num_bytes == -1) ? avail : std::min(avail, (size_t)num_bytes);
        chunk.assign(buf_.begin() + (ptrdiff_t)pos_, buf_.begin() + (ptrdiff_t)(pos_ + want));
        pos_ += want;
        pthread_mutex_unlock(&mu_);
        return make_byte_safearray(chunk.data(), chunk.size(), val);
    }
    HRESULT WINAPI Open(VARIANT, LONG mode, LONG, BSTR, BSTR) override
    {
        pthread_mutex_lock(&mu_);
        if (state_ != 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTOPEN_; }
        if (mode != 0) mode_ = mode;
        state_ = 1;
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        state_ = 0;
        pos_ = 0;
        buf_.clear();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SkipLine() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (type_ != 2) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        bool utf16 = !is_utf8() && !is_ascii();
        if (utf16) {
            while (pos_ + 1 < buf_.size()) {
                uint16_t ch = (uint16_t)(buf_[pos_] | (buf_[pos_ + 1] << 8));
                pos_ += 2;
                if (ch == '\n') break;
                if (ch == '\r') {
                    if (pos_ + 1 < buf_.size() && buf_[pos_] == '\n' && buf_[pos_ + 1] == 0) pos_ += 2;
                    break;
                }
            }
        } else {
            while (pos_ < buf_.size()) {
                uint8_t ch = buf_[pos_++];
                if (ch == '\n') break;
                if (ch == '\r') {
                    if (pos_ < buf_.size() && buf_[pos_] == '\n') pos_++;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Write(VARIANT buffer) override
    {
        VARIANT src = buffer;
        if (src.vt == (VT_BYREF | VT_VARIANT)) {
            if (!src.pvarVal || !tt_mem_readable(src.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
            src = *src.pvarVal;
        }
        SAFEARRAY *psa = nullptr;
        if (src.vt == (VT_ARRAY | VT_UI1)) {
            psa = src.parray;
        } else if (src.vt == (VT_ARRAY | VT_UI1 | VT_BYREF)) {
            if (!src.byref || !tt_mem_readable(src.byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
            memcpy(&psa, src.byref, sizeof(SAFEARRAY *));
        } else {
            return AD_ERR_INVALIDARG_;
        }
        if (!psa || !tt_mem_readable(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
        SAFEARRAY sa{};
        memcpy(&sa, psa, sizeof(sa));
        if (sa.cDims != 1 || sa.cbElements != 1) return E_INVALIDARG;
        size_t len = sa.rgsabound[0].cElements;
        if (len > kMaxStreamBytes) return E_OUTOFMEMORY;
        if (len > 0 && (!sa.pvData || !tt_mem_readable(sa.pvData, len))) return E_INVALIDARG;
        std::vector<uint8_t> tmp(len);
        if (len > 0) memcpy(tmp.data(), sa.pvData, len);

        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (type_ != 1) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        size_t end_pos = 0;
        if (!tt::checked_add(pos_, len, &end_pos) || end_pos > kMaxStreamBytes) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        if (end_pos > buf_.size()) buf_.resize(end_pos, 0);
        if (len > 0) memcpy(buf_.data() + pos_, tmp.data(), len);
        pos_ = end_pos;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetEOS() override
    {
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (pos_ < buf_.size()) buf_.resize(pos_);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI CopyTo(_Stream_ *dest, ADO_LONGPTR_ size) override
    {
        if (!dest || !tt_probe_com_slots(dest, {})) return E_INVALIDARG;
        if (size < -1) return E_INVALIDARG;
        std::vector<uint8_t> chunk;
        std::u16string txt;
        LONG src_type = 1;
        size_t start_pos = 0, advance_bytes = 0;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        src_type = type_;
        start_pos = pos_;
        if (pos_ < buf_.size() && size != 0) {
            if (src_type == 1) {
                size_t avail = buf_.size() - pos_;
                size_t want = (size == -1) ? avail : std::min(avail, (size_t)size);
                chunk.assign(buf_.begin() + (ptrdiff_t)pos_, buf_.begin() + (ptrdiff_t)(pos_ + want));
                advance_bytes = want;
            } else if (is_utf8()) {
                size_t s = pos_;
                if (s == 0 && buf_.size() >= 3 && buf_[0] == 0xEF && buf_[1] == 0xBB && buf_[2] == 0xBF) s = 3;
                std::u16string all = tt_utf8_to_u16(std::string(reinterpret_cast<const char *>(buf_.data() + s), buf_.size() - s));
                if (size == -1 || (size_t)size >= all.size()) {
                    txt = std::move(all);
                    advance_bytes = buf_.size() - start_pos;
                } else {
                    txt = all.substr(0, (size_t)size);
                    std::string enc = tt_u16_to_utf8(txt);
                    advance_bytes = std::min(buf_.size() - start_pos, (s - start_pos) + enc.size());
                }
            } else if (is_ascii()) {
                size_t avail = buf_.size() - pos_;
                size_t want = (size == -1) ? avail : std::min(avail, (size_t)size);
                txt.reserve(want);
                for (size_t i = 0; i < want; i++) txt.push_back((char16_t)buf_[pos_ + i]);
                advance_bytes = want;
            } else {
                size_t s = pos_;
                if (s == 0 && buf_.size() >= 2 && buf_[0] == 0xFF && buf_[1] == 0xFE) s = 2;
                size_t avail_chars = (buf_.size() - s) / 2;
                size_t want_chars = (size == -1) ? avail_chars : std::min(avail_chars, (size_t)size);
                txt.resize(want_chars);
                if (want_chars > 0) memcpy(&txt[0], buf_.data() + s, want_chars * 2);
                advance_bytes = (s - start_pos) + want_chars * 2;
            }
        }
        pthread_mutex_unlock(&mu_);

        if (advance_bytes == 0) return S_OK;
        HRESULT hr = S_OK;
        if (src_type == 1) {
            if (!tt_probe_com_slots(dest, {24}, false)) return E_INVALIDARG;
            VARIANT v; tt_VariantInit(&v);
            hr = make_byte_safearray(chunk.data(), chunk.size(), &v);
            if (hr < 0) return hr;
            { tt::AppCall app; hr = dest->Write(v); }
            tt_VariantClear(&v);
        } else {
            if (!tt_probe_com_slots(dest, {31}, false)) return E_INVALIDARG;
            BSTR b = alloc_bstr(txt);
            if (!b) return E_OUTOFMEMORY;
            { tt::AppCall app; hr = dest->WriteText(b, 0); }
            tt_SysFreeString(b);
        }
        if (hr >= 0) {
            pthread_mutex_lock(&mu_);
            if (state_ != 0 && pos_ == start_pos) {
                pos_ = std::min(buf_.size(), start_pos + advance_bytes);
            }
            pthread_mutex_unlock(&mu_);
        }
        return hr;
    }
    HRESULT WINAPI Flush() override
    {
        pthread_mutex_lock(&mu_);
        bool closed = (state_ == 0);
        pthread_mutex_unlock(&mu_);
        return closed ? AD_ERR_OBJECTCLOSED_ : S_OK;
    }
    HRESULT WINAPI SaveToFile(BSTR FileName, LONG options) override
    {
        std::u16string path;
        if (!safe_read_wstr(FileName, &path, false) || path.empty()) return E_INVALIDARG;
        if (options != 1 && options != 2) return E_INVALIDARG; /* adSaveCreateNotExist=1, adSaveCreateOverWrite=2 */
        std::vector<uint8_t> snap;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        snap = buf_;
        pthread_mutex_unlock(&mu_);

        if (options == 2)
            return tt_save_file(reinterpret_cast<const WCHAR *>(path.c_str()), snap.data(), snap.size(), 0, true) ? AD_ERR_WRITEFILE_ : S_OK;
        typedef HANDLE (WINAPI *fn_create)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *fn_write)(HANDLE, const void *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *fn_close)(HANDLE);
        auto create_f = lookup_fn<fn_create>("kernel32", "CreateFileW");
        auto write_f = lookup_fn<fn_write>("kernel32", "WriteFile");
        auto close_f = lookup_fn<fn_close>("kernel32", "CloseHandle");
        if (!create_f || !write_f || !close_f) return AD_ERR_WRITEFILE_;
        HANDLE h = create_f(reinterpret_cast<const WCHAR *>(path.c_str()), 0x40000000u /* GENERIC_WRITE */,
                            0, nullptr, 1u /* CREATE_NEW */, 0x80u, nullptr);
        if (h == (HANDLE)(intptr_t)-1) return AD_ERR_WRITEFILE_;
        size_t off = 0;
        BOOL ok = TRUE;
        while (off < snap.size()) {
            DWORD chunk = (DWORD)std::min(snap.size() - off, (size_t)0x100000u);
            DWORD wr = 0;
            if (!write_f(h, snap.data() + off, chunk, &wr, nullptr) || wr != chunk) { ok = FALSE; break; }
            off += wr;
        }
        close_f(h);
        return ok ? S_OK : AD_ERR_WRITEFILE_;
    }
    HRESULT WINAPI LoadFromFile(BSTR filename) override
    {
        std::u16string path;
        if (!safe_read_wstr(filename, &path, false) || path.empty()) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        bool closed = (state_ == 0);
        pthread_mutex_unlock(&mu_);
        if (closed) return AD_ERR_OBJECTCLOSED_;

        typedef HANDLE (WINAPI *fn_create)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *fn_read)(HANDLE, void *, DWORD, DWORD *, void *);
        typedef BOOL (WINAPI *fn_close)(HANDLE);
        auto create_f = lookup_fn<fn_create>("kernel32", "CreateFileW");
        auto read_f = lookup_fn<fn_read>("kernel32", "ReadFile");
        auto close_f = lookup_fn<fn_close>("kernel32", "CloseHandle");
        if (!create_f || !read_f || !close_f) return AD_ERR_READFILE_;
        HANDLE h = create_f(reinterpret_cast<const WCHAR *>(path.c_str()), 0x80000000u /* GENERIC_READ */,
                            1u /* FILE_SHARE_READ */, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
        if (h == (HANDLE)(intptr_t)-1) return AD_ERR_READFILE_;
        std::vector<uint8_t> data;
        uint8_t tmp[4096];
        for (;;) {
            DWORD rd = 0;
            if (!read_f(h, tmp, sizeof(tmp), &rd, nullptr) || rd > sizeof(tmp)) { close_f(h); return AD_ERR_READFILE_; }
            if (rd == 0) break;
            if (data.size() + rd > kMaxStreamBytes) { close_f(h); return E_OUTOFMEMORY; }
            data.insert(data.end(), tmp, tmp + rd);
        }
        close_f(h);
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        buf_ = std::move(data);
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI ReadText(LONG size, BSTR *str) override
    {
        if (!str || !tt_mem_writable(str, sizeof(BSTR))) return E_POINTER;
        *str = nullptr;
        if (size < -2) return E_INVALIDARG;
        std::u16string result;
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (type_ != 2) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        if (pos_ < buf_.size() && size != 0) {
            if (is_utf8()) {
                size_t start = pos_;
                if (start == 0 && buf_.size() >= 3 && buf_[0] == 0xEF && buf_[1] == 0xBB && buf_[2] == 0xBF) {
                    start = 3; pos_ = 3;
                }
                size_t end = buf_.size();
                if (size == -2) { /* adReadLine */
                    for (size_t i = start; i < buf_.size(); i++) {
                        if (buf_[i] == '\n') { end = i; pos_ = i + 1; goto utf8_done; }
                        if (buf_[i] == '\r') {
                            end = i;
                            pos_ = (i + 1 < buf_.size() && buf_[i + 1] == '\n') ? i + 2 : i + 1;
                            goto utf8_done;
                        }
                    }
                    pos_ = buf_.size();
                utf8_done:;
                } else {
                    std::u16string all = tt_utf8_to_u16(std::string(reinterpret_cast<const char *>(buf_.data() + start), buf_.size() - start));
                    if (size == -1 || (size_t)size >= all.size()) {
                        result = std::move(all);
                        pos_ = buf_.size();
                    } else {
                        result = all.substr(0, (size_t)size);
                        std::string enc = tt_u16_to_utf8(result);
                        pos_ = std::min(buf_.size(), start + enc.size());
                    }
                    goto done_text;
                }
                result = tt_utf8_to_u16(std::string(reinterpret_cast<const char *>(buf_.data() + start), end - start));
            } else if (is_ascii()) {
                size_t start = pos_;
                size_t end = buf_.size();
                if (size == -2) {
                    for (size_t i = start; i < buf_.size(); i++) {
                        if (buf_[i] == '\n') { end = i; pos_ = i + 1; goto asc_done; }
                        if (buf_[i] == '\r') {
                            end = i;
                            pos_ = (i + 1 < buf_.size() && buf_[i + 1] == '\n') ? i + 2 : i + 1;
                            goto asc_done;
                        }
                    }
                    pos_ = buf_.size();
                asc_done:;
                } else if (size >= 0) {
                    size_t avail = buf_.size() - start;
                    end = start + std::min(avail, (size_t)size);
                    pos_ = end;
                } else {
                    pos_ = buf_.size();
                }
                for (size_t i = start; i < end; i++) result.push_back((char16_t)buf_[i]);
            } else {
                /* UTF-16LE */
                if (pos_ == 0 && buf_.size() >= 2 && buf_[0] == 0xFF && buf_[1] == 0xFE) pos_ = 2;
                size_t avail_chars = (buf_.size() - pos_) / 2;
                if (size == -2) {
                    while (pos_ + 1 < buf_.size()) {
                        char16_t ch = (char16_t)(buf_[pos_] | (buf_[pos_ + 1] << 8));
                        pos_ += 2;
                        if (ch == u'\n') break;
                        if (ch == u'\r') {
                            if (pos_ + 1 < buf_.size() && buf_[pos_] == '\n' && buf_[pos_ + 1] == 0) pos_ += 2;
                            break;
                        }
                        result.push_back(ch);
                    }
                } else {
                    size_t want = (size == -1) ? avail_chars : std::min(avail_chars, (size_t)size);
                    result.resize(want);
                    if (want > 0) memcpy(&result[0], buf_.data() + pos_, want * 2);
                    pos_ += want * 2;
                }
            }
        }
    done_text:
        pthread_mutex_unlock(&mu_);
        return copy_bstr_out(result, str);
    }
    HRESULT WINAPI WriteText(BSTR data, LONG options) override
    {
        std::u16string text;
        if (!safe_read_wstr(data, &text, true)) return E_INVALIDARG;
        if (options != 0 && options != 1) return E_INVALIDARG; /* adWriteChar=0, adWriteLine=1 */
        pthread_mutex_lock(&mu_);
        if (state_ == 0) { pthread_mutex_unlock(&mu_); return AD_ERR_OBJECTCLOSED_; }
        if (type_ != 2) { pthread_mutex_unlock(&mu_); return AD_ERR_ILLEGALOPERATION_; }
        if (options == 1) {
            if (line_sep_ == -1) { text.push_back(u'\r'); text.push_back(u'\n'); }
            else if (line_sep_ == 10) text.push_back(u'\n');
            else text.push_back(u'\r');
        }
        std::vector<uint8_t> bytes;
        if (is_utf8()) {
            std::string u = tt_u16_to_utf8(text);
            bytes.assign(u.begin(), u.end());
        } else if (is_ascii()) {
            bytes.reserve(text.size());
            for (char16_t c : text) bytes.push_back((uint8_t)(c & 0xFFu));
        } else {
            if (pos_ == 0 && buf_.empty() && !text.empty()) {
                bytes.resize(2 + text.size() * 2);
                bytes[0] = 0xFF;
                bytes[1] = 0xFE;
                memcpy(bytes.data() + 2, text.data(), text.size() * 2);
            } else {
                bytes.resize(text.size() * 2);
                if (!text.empty()) memcpy(bytes.data(), text.data(), bytes.size());
            }
        }
        size_t end_pos = 0;
        if (!tt::checked_add(pos_, bytes.size(), &end_pos) || end_pos > kMaxStreamBytes) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        if (end_pos > buf_.size()) buf_.resize(end_pos, 0);
        if (!bytes.empty()) memcpy(buf_.data() + pos_, bytes.data(), bytes.size());
        pos_ = end_pos;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Cancel() override { return S_OK; }
};

/* ================================================================== 5. oledb32 (5 classes) & 6. msdasql (2 classes) */

typedef WORD      DBTYPE_;
typedef DWORD     DBSTATUS_;
typedef ULONG_PTR DBLENGTH_;
typedef ULONG_PTR HROW_;
typedef ULONG_PTR HCHAPTER_;
typedef LONG_PTR  COMPATIBLE_LONG_;

struct DCINFO_ {
    DWORD eInfoType;
    VARIANT vData;
};

struct OLEDB_ERRORINFO_ {
    HRESULT hrError;
    DWORD dwMinor;
    GUID clsid;
    GUID iid;
    DISPID dispid;
};

struct IDataSourceLocator_ : IDispatch {
    virtual HRESULT WINAPI get_hWnd(COMPATIBLE_LONG_ *phwndParent) = 0;
    virtual HRESULT WINAPI put_hWnd(COMPATIBLE_LONG_ hwndParent) = 0;
    virtual HRESULT WINAPI PromptNew(IDispatch **ppADOConnection) = 0;
    virtual HRESULT WINAPI PromptEdit(IDispatch **ppADOConnection, VARIANT_BOOL *pbSuccess) = 0;
};

struct IDBPromptInitialize_ : IUnknown {
    virtual HRESULT WINAPI PromptDataSource(IUnknown *pUnkOuter, HANDLE hWndParent, DWORD dwPromptOptions,
                                            ULONG cSourceTypeFilter, DWORD *rgSourceTypeFilter,
                                            WCHAR *pwszszzProviderFilter, const GUID &riid,
                                            IUnknown **ppDataSource) = 0;
    virtual HRESULT WINAPI PromptFileName(HANDLE hWndParent, ULONG dwPromptOptions, WCHAR *pwszInitialDirectory,
                                          WCHAR *pwszInitialFile, WCHAR **ppwszSelectedFile) = 0;
};

struct IDataInitialize_ : IUnknown {
    virtual HRESULT WINAPI GetDataSource(IUnknown *pUnkOuter, DWORD dwClsCtx, const WCHAR *pwszInitString,
                                         const GUID &riid, IUnknown **ppDataSource) = 0;
    virtual HRESULT WINAPI GetInitializationString(IUnknown *pDataSource, BYTE fIncludePassword,
                                                   WCHAR **ppwszInitString) = 0;
    virtual HRESULT WINAPI CreateDBInstance(const GUID &clsidProvider, IUnknown *pUnkOuter, DWORD dwClsCtx,
                                            WCHAR *pwszReserved, const GUID &riid, IUnknown **ppDataSource) = 0;
    virtual HRESULT WINAPI CreateDBInstanceEx(const GUID &clsidProvider, IUnknown *pUnkOuter, DWORD dwClsCtx,
                                              WCHAR *pwszReserved, void *pServerInfo, DWORD cmq, void *results) = 0;
    virtual HRESULT WINAPI LoadStringFromStorage(const WCHAR *pwszFileName, WCHAR **ppwszInitString) = 0;
    virtual HRESULT WINAPI WriteStringToStorage(const WCHAR *pwszFileName, const WCHAR *pwszInitString,
                                                DWORD dwCreationDisposition) = 0;
};

struct IDataConvert_ : IUnknown {
    virtual HRESULT WINAPI DataConvert(DBTYPE_ wSrcType, DBTYPE_ wDstType, DBLENGTH_ cbSrcLength,
                                       DBLENGTH_ *pcbDstLength, void *pSrc, void *pDst,
                                       DBLENGTH_ cbDstMaxLength, DBSTATUS_ dbsSrcStatus,
                                       DBSTATUS_ *pdbsDstStatus, BYTE bPrecision, BYTE bScale,
                                       DWORD dwFlags) = 0;
    virtual HRESULT WINAPI CanConvert(DBTYPE_ wSrcType, DBTYPE_ wDstType) = 0;
    virtual HRESULT WINAPI GetConversionSize(DBTYPE_ wSrcType, DBTYPE_ wDstType, DBLENGTH_ *pcbSrcLength,
                                             DBLENGTH_ *pcbDstLength, void *pSrc) = 0;
};

struct IDCInfo_ : IUnknown {
    virtual HRESULT WINAPI GetInfo(ULONG cInfo, DWORD rgeInfoType[], DCINFO_ **prgInfo) = 0;
    virtual HRESULT WINAPI SetInfo(ULONG cInfo, DCINFO_ prgInfo[]) = 0;
};

struct IErrorRecords_ : IUnknown {
    virtual HRESULT WINAPI AddErrorRecord(OLEDB_ERRORINFO_ *pErrorInfo, DWORD dwLookupID, DISPPARAMS *pdispparams,
                                          IUnknown *punkCustomError, DWORD dwDynamicErrorID) = 0;
    virtual HRESULT WINAPI GetBasicErrorInfo(ULONG ulRecordNum, OLEDB_ERRORINFO_ *pErrorInfo) = 0;
    virtual HRESULT WINAPI GetCustomErrorObject(ULONG ulRecordNum, const GUID &riid, IUnknown **ppObject) = 0;
    virtual HRESULT WINAPI GetErrorInfo(ULONG ulRecordNum, LCID lcid, IErrorInfo_ **ppErrorInfo) = 0;
    virtual HRESULT WINAPI GetErrorParameters(ULONG ulRecordNum, DISPPARAMS *pdispparams) = 0;
    virtual HRESULT WINAPI GetRecordCount(ULONG *records) = 0;
};

struct IRowPosition_ : IUnknown {
    virtual HRESULT WINAPI ClearRowPosition() = 0;
    virtual HRESULT WINAPI GetRowPosition(HCHAPTER_ *chapter, HROW_ *row, DWORD *position_flags) = 0;
    virtual HRESULT WINAPI GetRowset(const GUID &riid, IUnknown **rowset) = 0;
    virtual HRESULT WINAPI Initialize(IUnknown *rowset) = 0;
    virtual HRESULT WINAPI SetRowPosition(HCHAPTER_ chapter, HROW_ row, DWORD flags) = 0;
};

struct IDBInitialize_ : IUnknown {
    virtual HRESULT WINAPI Initialize() = 0;
    virtual HRESULT WINAPI Uninitialize() = 0;
};


struct ISourcesRowset_ : IUnknown {
    virtual HRESULT WINAPI GetSourcesRowset(IUnknown *pUnkOuter, const GUID &riid, ULONG cPropertySets,
                                            void *rgProperties, IUnknown **ppSourcesRowset) = 0;
};

struct OleDbInitPropDef_ { DWORD id; VARTYPE vt; const char16_t *name; };
static const OleDbInitPropDef_ kOleDbInitProps_[] = {
    { 0x0009 /* DBPROP_AUTH_PASSWORD */,                   VT_BSTR,                u"Password" },
    { 0x000B /* DBPROP_AUTH_PERSIST_SENSITIVE_AUTHINFO */, VT_BOOL,                u"Persist Security Info" },
    { 0x000C /* DBPROP_AUTH_USERID */,                     VT_BSTR,                u"User ID" },
    { 0x003B /* DBPROP_INIT_DATASOURCE */,                 VT_BSTR,                u"Data Source" },
    { 0x003C /* DBPROP_INIT_HWND */,                       TT_64 ? VT_I8 : VT_I4,  u"Window Handle" },
    { 0x003E /* DBPROP_INIT_LOCATION */,                   VT_BSTR,                u"Location" },
    { 0x003F /* DBPROP_INIT_MODE */,                       VT_I4,                  u"Mode" },
    { 0x0040 /* DBPROP_INIT_PROMPT */,                     VT_I2,                  u"Prompt" },
    { 0x0042 /* DBPROP_INIT_TIMEOUT */,                    VT_I4,                  u"Connect Timeout" },
    { 0x00A0 /* DBPROP_INIT_PROVIDERSTRING */,             VT_BSTR,                u"Extended Properties" },
    { 0x00BA /* DBPROP_INIT_LCID */,                       VT_I4,                  u"Locale Identifier" },
    { 0x00E9 /* DBPROP_INIT_CATALOG */,                    VT_BSTR,                u"Initial Catalog" },
    { 0x00F8 /* DBPROP_INIT_OLEDBSERVICES */,              VT_I4,                  u"OLE DB Services" },
    { 0x011C /* DBPROP_INIT_GENERALTIMEOUT */,             VT_I4,                  u"General Timeout" },
};

static std::u16string oledb_trim(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == u' ' || s[a] == u'\t' || s[a] == u'\r' || s[a] == u'\n')) a++;
    while (b > a && (s[b - 1] == u' ' || s[b - 1] == u'\t' || s[b - 1] == u'\r' || s[b - 1] == u'\n')) b--;
    return s.substr(a, b - a);
}

static bool oledb_ieq(const std::u16string &a, const char16_t *b) { return b && tt_u16_ieq(a, b); }

static bool oledb_parse_i64(const std::u16string &s, int64_t *out)
{
    if (s.empty()) return false;
    size_t i = 0;
    bool neg = false;
    if (s[i] == u'-') { neg = true; i++; }
    else if (s[i] == u'+') { i++; }
    if (i >= s.size()) return false;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    uint64_t v = 0;
    for (; i < s.size(); i++) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        uint64_t d = (uint64_t)(s[i] - u'0');
        if (v > (limit - d) / 10u) return false;
        v = v * 10u + d;
    }
    *out = neg ? (int64_t)(0u - v) : (int64_t)v;
    return true;
}

static bool oledb_parse_mode(const std::u16string &val, LONG *out)
{
    LONG mask = 0;
    size_t pos = 0;
    bool any = false;
    while (pos <= val.size()) {
        size_t bar = val.find(u'|', pos);
        std::u16string tok = oledb_trim(bar == std::u16string::npos ? val.substr(pos) : val.substr(pos, bar - pos));
        if (tok.empty()) return false;
        any = true;
        int64_t num = 0;
        if (oledb_ieq(tok, u"Read")) mask |= 1;
        else if (oledb_ieq(tok, u"Write")) mask |= 2;
        else if (oledb_ieq(tok, u"ReadWrite")) mask |= 3;
        else if (oledb_ieq(tok, u"Share Deny Read")) mask |= 4;
        else if (oledb_ieq(tok, u"Share Deny Write")) mask |= 8;
        else if (oledb_ieq(tok, u"Share Exclusive")) mask |= 12;
        else if (oledb_ieq(tok, u"Share Deny None")) mask |= 16;
        else if (oledb_parse_i64(tok, &num) && num >= INT32_MIN && num <= INT32_MAX) mask |= (LONG)num;
        else return false;
        if (bar == std::u16string::npos) break;
        pos = bar + 1;
    }
    if (!any) return false;
    *out = mask;
    return true;
}

static HRESULT datainit_get_data_source(IUnknown *pUnkOuter, const WCHAR *initStr,
                                        const GUID &riid, IUnknown **ppDataSource)
{
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!ppDataSource || !tt_mem_writable(ppDataSource, sizeof(IUnknown *))) return E_INVALIDARG;
    if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
    std::u16string s;
    if (!safe_read_wstr(initStr, &s, true)) return E_INVALIDARG;

    struct ParsedProp { DWORD id; VARTYPE vt; std::u16string val; LONG mode_val = 0; };
    std::vector<ParsedProp> parsed;
    std::u16string extra_prov;
    auto upsert = [&](DWORD id, VARTYPE vt, const std::u16string &val, LONG mode_val = 0) {
        for (auto &p : parsed) {
            if (p.id == id) { p.val = val; p.mode_val = mode_val; return; }
        }
        parsed.push_back({ id, vt, val, mode_val });
    };

    size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && (s[pos] == u' ' || s[pos] == u'\t' || s[pos] == u';')) pos++;
        if (pos >= s.size()) break;
        size_t eq = s.find(u'=', pos);
        size_t semi = s.find(u';', pos);
        if (semi != std::u16string::npos && (eq == std::u16string::npos || semi < eq)) {
            pos = semi + 1;
            continue;
        }
        if (eq == std::u16string::npos) break;
        std::u16string key = oledb_trim(s.substr(pos, eq - pos));
        pos = eq + 1;
        while (pos < s.size() && (s[pos] == u' ' || s[pos] == u'\t')) pos++;
        std::u16string val;
        if (pos < s.size() && (s[pos] == u'"' || s[pos] == u'\'')) {
            char16_t q = s[pos++];
            while (pos < s.size()) {
                if (s[pos] == q) {
                    if (pos + 1 < s.size() && s[pos + 1] == q) { val.push_back(q); pos += 2; continue; }
                    pos++;
                    break;
                }
                val.push_back(s[pos++]);
            }
            while (pos < s.size() && s[pos] != u';') pos++;
            if (pos < s.size() && s[pos] == u';') pos++;
        } else {
            size_t semi = s.find(u';', pos);
            if (semi == std::u16string::npos) { val = oledb_trim(s.substr(pos)); pos = s.size(); }
            else { val = oledb_trim(s.substr(pos, semi - pos)); pos = semi + 1; }
        }
        if (key.empty() || oledb_ieq(key, u"Provider")) continue;
        const OleDbInitPropDef_ *def = nullptr;
        for (const auto &d : kOleDbInitProps_) {
            if (oledb_ieq(key, d.name)) { def = &d; break; }
        }
        if (!def) {
            if (!extra_prov.empty()) extra_prov.push_back(u';');
            extra_prov += key + u"=" + val;
            continue;
        }
        if (def->id == 0x003F /* DBPROP_INIT_MODE */) {
            LONG m = 0;
            if (!oledb_parse_mode(val, &m)) return E_INVALIDARG;
            upsert(def->id, def->vt, val, m);
        } else {
            upsert(def->id, def->vt, val);
        }
    }
    if (!extra_prov.empty()) {
        bool merged = false;
        for (auto &p : parsed) {
            if (p.id == 0x00A0 /* DBPROP_INIT_PROVIDERSTRING */) {
                if (!p.val.empty() && p.val.back() != u';') p.val.push_back(u';');
                p.val += extra_prov;
                merged = true;
                break;
            }
        }
        if (!merged) parsed.push_back({ 0x00A0, VT_BSTR, extra_prov, 0 });
    }

    IUnknown *ds = *ppDataSource;
    bool created = false;
    if (ds) {
        if (!tt_probe_com_slots(ds, {})) return E_INVALIDARG;
    } else {
        HRESULT hr = tt_com_create(CLSID_MSDASQL_, riid, reinterpret_cast<void **>(&ds));
        if (hr < 0) return hr;
        created = true;
    }

    if (!parsed.empty()) {
        if (IDBProperties_ *props = qi_guest<IDBProperties_>(ds, IID_IDBProperties_, {5})) {
            std::vector<DBPROP_> dbprops(parsed.size());
            bool bad_val = false;
            for (size_t i = 0; i < parsed.size(); i++) {
                memset(&dbprops[i], 0, sizeof(DBPROP_));
                dbprops[i].dwPropertyID = parsed[i].id;
                dbprops[i].dwOptions = 0; /* DBPROPOPTIONS_REQUIRED */
                dbprops[i].dwStatus = 0;
                tt_VariantInit(&dbprops[i].vValue);
                if (parsed[i].vt == VT_BSTR) {
                    dbprops[i].vValue.vt = VT_BSTR;
                    dbprops[i].vValue.bstrVal = alloc_bstr(parsed[i].val);
                } else if (parsed[i].vt == VT_BOOL) {
                    dbprops[i].vValue.vt = VT_BOOL;
                    if (oledb_ieq(parsed[i].val, u"True") || parsed[i].val == u"1")
                        dbprops[i].vValue.boolVal = VARIANT_TRUE;
                    else if (oledb_ieq(parsed[i].val, u"False") || parsed[i].val == u"0")
                        dbprops[i].vValue.boolVal = VARIANT_FALSE;
                    else
                        bad_val = true;
                } else if (parsed[i].id == 0x003F) {
                    dbprops[i].vValue.vt = VT_I4;
                    dbprops[i].vValue.lVal = parsed[i].mode_val;
                } else {
                    int64_t num = 0;
                    if (!oledb_parse_i64(parsed[i].val, &num)) { bad_val = true; }
                    else if (parsed[i].vt == VT_I2) {
                        if (num < INT16_MIN || num > INT16_MAX) bad_val = true;
                        else { dbprops[i].vValue.vt = VT_I2; dbprops[i].vValue.iVal = (SHORT)num; }
                    } else if (parsed[i].vt == VT_I8) {
                        dbprops[i].vValue.vt = VT_I8; dbprops[i].vValue.llVal = num;
                    } else {
                        if (num < INT32_MIN || num > INT32_MAX) bad_val = true;
                        else { dbprops[i].vValue.vt = VT_I4; dbprops[i].vValue.lVal = (LONG)num; }
                    }
                }
            }
            HRESULT hr = S_OK;
            if (!bad_val) {
                DBPROPSET_ set;
                set.rgProperties = dbprops.data();
                set.cProperties = (ULONG)dbprops.size();
                set.guidPropertySet = DBPROPSET_DBINIT_;
                { tt::AppCall app; hr = props->SetProperties(1, &set); }
            } else {
                hr = E_INVALIDARG;
            }
            for (auto &dp : dbprops) tt_VariantClear(&dp.vValue);
            tt::com_release_safe(props);
            if (hr < 0) {
                if (created) tt::com_release_safe(ds);
                return hr;
            }
        }
    }

    if (created) *ppDataSource = ds;
    return S_OK;
}

static HRESULT datainit_get_init_string(IUnknown *pDataSource, BYTE fIncludePassword, WCHAR **ppwszInitString)
{
    if (!pDataSource || !tt_probe_com_slots(pDataSource, {})) return E_INVALIDARG;
    if (!ppwszInitString || !tt_mem_writable(ppwszInitString, sizeof(WCHAR *))) return E_INVALIDARG;
    std::u16string out = u"Provider=MSDASQL.1";

    if (IDBProperties_ *props = qi_guest<IDBProperties_>(pDataSource, IID_IDBProperties_, {3})) {
        tt::UnwindUndo props_undo(props, [](void *p) { tt::com_release_safe(static_cast<IDBProperties_ *>(p)); });
        ULONG cSets = 0;
        void *rawSets = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = props->GetProperties(0, nullptr, &cSets, &rawSets); }
        if (ghr >= 0 && rawSets &&
            cSets > 0 && cSets <= 1024 && tt_mem_readable(rawSets, cSets * sizeof(DBPROPSET_))) {
            DBPROPSET_ *sets = (DBPROPSET_ *)rawSets;
            for (ULONG s = 0; s < cSets; s++) {
                DBPROPSET_ ps{};
                memcpy(&ps, &sets[s], sizeof(ps));
                bool valid_props = ps.rgProperties && ps.cProperties <= 4096 &&
                                   (ps.cProperties == 0 ||
                                    tt_mem_writable(ps.rgProperties, ps.cProperties * sizeof(DBPROP_)));
                if (ps.guidPropertySet == DBPROPSET_DBINIT_ && valid_props) {
                    for (ULONG i = 0; i < ps.cProperties; i++) {
                        DBPROP_ dp{};
                        memcpy(&dp, &ps.rgProperties[i], sizeof(dp));
                        DWORD pid = dp.dwPropertyID;
                        if (pid == 0x003C || pid == 0x0040 || pid == 0x0042 ||
                            pid == 0x011C || pid == 0x00F8 || pid == 0x00BA) continue;
                        if (pid == 0x0009 && !fIncludePassword) continue;
                        if (dp.vValue.vt == VT_EMPTY || dp.vValue.vt == VT_NULL) continue;
                        const char16_t *pname = nullptr;
                        for (const auto &d : kOleDbInitProps_) {
                            if (d.id == pid) { pname = d.name; break; }
                        }
                        if (!pname) continue;
                        if (dp.vValue.vt == VT_BSTR && dp.vValue.bstrVal) {
                            std::u16string v;
                            if (!safe_read_wstr(dp.vValue.bstrVal, &v, false) || v.empty()) continue;
                            bool need_quote = (v.front() == u' ' || v.back() == u' ' ||
                                               v.find(u';') != std::u16string::npos ||
                                               v.find(u'"') != std::u16string::npos ||
                                               v.find(u'\'') != std::u16string::npos);
                            out.push_back(u';');
                            out += pname;
                            out.push_back(u'=');
                            if (need_quote) {
                                out.push_back(u'"');
                                for (char16_t ch : v) {
                                    if (ch == u'"') out.push_back(u'"');
                                    out.push_back(ch);
                                }
                                out.push_back(u'"');
                            } else {
                                out += v;
                            }
                        } else if (dp.vValue.vt == VT_BOOL) {
                            out.push_back(u';');
                            out += pname;
                            out += (dp.vValue.boolVal ? u"=True" : u"=False");
                        }
                    }
                }
                if (valid_props) {
                    for (ULONG i = 0; i < ps.cProperties; i++)
                        tt_VariantClear(&ps.rgProperties[i].vValue);
                    tt_CoTaskMemFree(ps.rgProperties);
                }
            }
            tt_CoTaskMemFree(sets);
        }
        props_undo.end();
        tt::com_release_safe(props);
    }

    WCHAR *res = alloc_cotask_wstr(out);
    if (!res) return E_OUTOFMEMORY;
    *ppwszInitString = res;
    return S_OK;
}

static HRESULT datainit_create_db_instance(const GUID &clsidProvider, IUnknown *pUnkOuter,
                                           const GUID &riid, IUnknown **ppDataSource)
{
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!tt_mem_readable(tt_refiid_ptr(clsidProvider), sizeof(GUID)) || !tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
    if (!ppDataSource || !tt_mem_writable(ppDataSource, sizeof(IUnknown *))) return E_INVALIDARG;
    *ppDataSource = nullptr;
    return tt_com_create(clsidProvider, riid, reinterpret_cast<void **>(ppDataSource));
}

struct MULTI_QI_ {
    const GUID *pIID;
    IUnknown *pItf;
    HRESULT hr;
};

static HRESULT datainit_create_db_instance_ex(const GUID &clsidProvider, IUnknown *pUnkOuter,
                                              DWORD cmq, void *rgmq)
{
    if (pUnkOuter) return CLASS_E_NOAGGREGATION;
    if (!tt_mem_readable(tt_refiid_ptr(clsidProvider), sizeof(GUID))) return E_INVALIDARG;
    size_t bytes = 0;
    if (cmq == 0 || !rgmq || !tt::checked_mul((size_t)cmq, sizeof(MULTI_QI_), &bytes) || !tt_mem_writable(rgmq, bytes))
        return E_INVALIDARG;
    auto *mq = static_cast<MULTI_QI_ *>(rgmq);
    for (DWORD i = 0; i < cmq; i++) { mq[i].pItf = nullptr; mq[i].hr = E_NOINTERFACE; }
    IUnknown *unk = nullptr;
    HRESULT hr = tt_com_create(clsidProvider, IID_IUnknown, reinterpret_cast<void **>(&unk));
    if (hr < 0 || !unk) {
        HRESULT fail_hr = hr < 0 ? hr : E_FAIL;
        for (DWORD i = 0; i < cmq; i++) mq[i].hr = fail_hr;
        return fail_hr;
    }
    DWORD ok_cnt = 0;
    for (DWORD i = 0; i < cmq; i++) {
        const GUID *piid = mq[i].pIID;
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) {
            mq[i].hr = E_INVALIDARG;
            continue;
        }
        GUID iid_copy{};
        memcpy(&iid_copy, piid, sizeof(iid_copy));
        IUnknown *itf = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = unk->QueryInterface(iid_copy, reinterpret_cast<void **>(&itf)); }
        mq[i].pItf = (qhr >= 0) ? itf : nullptr;
        mq[i].hr = qhr;
        if (qhr >= 0) ok_cnt++;
    }
    { tt::AppCall app; unk->Release(); }
    if (ok_cnt == cmq) return S_OK;
    return ok_cnt > 0 ? (HRESULT)0x00080012u /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}

static HRESULT datainit_load_string_from_storage(const WCHAR *pwszFileName, WCHAR **ppwszInitString)
{
    std::u16string p;
    if (!safe_read_wstr(pwszFileName, &p, false) || p.empty()) return E_INVALIDARG;
    if (!ppwszInitString || !tt_mem_writable(ppwszInitString, sizeof(WCHAR *))) return E_INVALIDARG;
    *ppwszInitString = nullptr;
    return STG_E_FILENOTFOUND_;
}

static HRESULT datainit_write_string_to_storage(const WCHAR *pwszFileName, const WCHAR *pwszInitString)
{
    std::u16string p, s;
    if (!safe_read_wstr(pwszFileName, &p, false) || !safe_read_wstr(pwszInitString, &s, true)) return E_INVALIDARG;
    return S_OK;
}

class DataInitializeObj final : public tt::Com<DataInitializeObj, IDataInitialize_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDataInitialize_) {
            AddRef(); *out = static_cast<IDataInitialize_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetDataSource(IUnknown *pUnkOuter, DWORD, const WCHAR *initStr,
                                 const GUID &riid, IUnknown **ppDataSource) override
    {
        return datainit_get_data_source(pUnkOuter, initStr, riid, ppDataSource);
    }
    HRESULT WINAPI GetInitializationString(IUnknown *pDataSource, BYTE fIncludePassword, WCHAR **ppwszInitString) override
    {
        return datainit_get_init_string(pDataSource, fIncludePassword, ppwszInitString);
    }
    HRESULT WINAPI CreateDBInstance(const GUID &clsidProvider, IUnknown *pUnkOuter, DWORD,
                                    WCHAR *, const GUID &riid, IUnknown **ppDataSource) override
    {
        return datainit_create_db_instance(clsidProvider, pUnkOuter, riid, ppDataSource);
    }
    HRESULT WINAPI CreateDBInstanceEx(const GUID &clsidProvider, IUnknown *pUnkOuter, DWORD,
                                      WCHAR *, void *, DWORD cmq, void *rgmq) override
    {
        return datainit_create_db_instance_ex(clsidProvider, pUnkOuter, cmq, rgmq);
    }
    HRESULT WINAPI LoadStringFromStorage(const WCHAR *pwszFileName, WCHAR **ppwszInitString) override
    {
        return datainit_load_string_from_storage(pwszFileName, ppwszInitString);
    }
    HRESULT WINAPI WriteStringToStorage(const WCHAR *pwszFileName, const WCHAR *pwszInitString, DWORD) override
    {
        return datainit_write_string_to_storage(pwszFileName, pwszInitString);
    }
};

class DataLinksObj final : public tt::Com<DataLinksObj, IDataSourceLocator_> {
    COMPATIBLE_LONG_ hwnd_ = 0;

    class PromptTearOff final : public IDBPromptInitialize_ {
        DataLinksObj *p_;
    public:
        explicit PromptTearOff(DataLinksObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI PromptDataSource(IUnknown *, HANDLE, DWORD, ULONG, DWORD *, WCHAR *, const GUID &, IUnknown **pp) override
        {
            if (pp && !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            if (pp) *pp = nullptr;
            return (HRESULT)0x80040E4E; /* DB_E_CANCELED */
        }
        HRESULT WINAPI PromptFileName(HANDLE, ULONG, WCHAR *, WCHAR *, WCHAR **pp) override
        {
            if (pp && !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            if (pp) *pp = nullptr;
            return (HRESULT)0x80040E4E;
        }
    };

    class InitTearOff final : public IDataInitialize_ {
        DataLinksObj *p_;
    public:
        explicit InitTearOff(DataLinksObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetDataSource(IUnknown *o, DWORD, const WCHAR *s, const GUID &r, IUnknown **pp) override
        {
            return datainit_get_data_source(o, s, r, pp);
        }
        HRESULT WINAPI GetInitializationString(IUnknown *d, BYTE fIncludePassword, WCHAR **s) override
        {
            return datainit_get_init_string(d, fIncludePassword, s);
        }
        HRESULT WINAPI CreateDBInstance(const GUID &clsid, IUnknown *o, DWORD, WCHAR *, const GUID &r, IUnknown **pp) override
        {
            return datainit_create_db_instance(clsid, o, r, pp);
        }
        HRESULT WINAPI CreateDBInstanceEx(const GUID &clsid, IUnknown *o, DWORD, WCHAR *, void *, DWORD cmq, void *rgmq) override
        {
            return datainit_create_db_instance_ex(clsid, o, cmq, rgmq);
        }
        HRESULT WINAPI LoadStringFromStorage(const WCHAR *f, WCHAR **s) override
        {
            return datainit_load_string_from_storage(f, s);
        }
        HRESULT WINAPI WriteStringToStorage(const WCHAR *f, const WCHAR *s, DWORD) override
        {
            return datainit_write_string_to_storage(f, s);
        }
    };

    PromptTearOff prompt_{ this };
    InitTearOff init_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDataSourceLocator_) {
            AddRef(); *out = static_cast<IDataSourceLocator_ *>(this); return S_OK;
        }
        if (*riid == IID_IDBPromptInitialize_) {
            AddRef(); *out = static_cast<IDBPromptInitialize_ *>(&prompt_); return S_OK;
        }
        if (*riid == IID_IDataInitialize_) {
            AddRef(); *out = static_cast<IDataInitialize_ *>(&init_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_hWnd(COMPATIBLE_LONG_ *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(COMPATIBLE_LONG_))) return E_POINTER;
        *p = __atomic_load_n(&hwnd_, __ATOMIC_ACQUIRE); return S_OK;
    }
    HRESULT WINAPI put_hWnd(COMPATIBLE_LONG_ h) override { __atomic_store_n(&hwnd_, h, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI PromptNew(IDispatch **pp) override
    {
        if (!pp) return E_INVALIDARG;
        if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        return (HRESULT)0x80040E4E; /* DB_E_CANCELED */
    }
    HRESULT WINAPI PromptEdit(IDispatch **, VARIANT_BOOL *pb) override
    {
        if (!pb || !tt_mem_writable(pb, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pb = VARIANT_FALSE; return S_OK;
    }
};

class DataConvertObj final : public tt::Com<DataConvertObj, IDataConvert_> {
    DWORD dc_version_ = 0x0110;

    struct DbDate_ { SHORT year; USHORT month, day; };
    struct DbTime_ { USHORT hour, minute, second; };
    struct DbTs_ { SHORT year; USHORT month, day, hour, minute, second; ULONG fraction; };
    struct DbNum_ { BYTE precision, scale, sign; BYTE val[16]; };
    static_assert(sizeof(DbDate_) == 6 && sizeof(DbTime_) == 6 && sizeof(DbTs_) == 16 && sizeof(DbNum_) == 19, "OLE DB struct ABI");

    class DCInfoTearOff final : public IDCInfo_ {
        DataConvertObj *p_;
    public:
        explicit DCInfoTearOff(DataConvertObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetInfo(ULONG cInfo, DWORD rgeInfoType[], DCINFO_ **prgInfo) override
        {
            if (!prgInfo || !tt_mem_writable(prgInfo, sizeof(DCINFO_ *))) return E_INVALIDARG;
            *prgInfo = nullptr;
            if (cInfo == 0) return S_OK;
            size_t in_bytes = 0, out_bytes = 0;
            if (!tt::checked_mul((size_t)cInfo, sizeof(DWORD), &in_bytes) ||
                !tt::checked_mul((size_t)cInfo, sizeof(DCINFO_), &out_bytes)) return E_INVALIDARG;
            if (!rgeInfoType || !tt_mem_readable(rgeInfoType, in_bytes)) return E_INVALIDARG;
            DCINFO_ *arr = (DCINFO_ *)tt_CoTaskMemAlloc(out_bytes);
            if (!arr) return E_OUTOFMEMORY;
            memset(arr, 0, out_bytes);
            for (ULONG i = 0; i < cInfo; i++) {
                arr[i].eInfoType = rgeInfoType[i];
                tt_VariantInit(&arr[i].vData);
                if (rgeInfoType[i] == 1) { /* DCINFOTYPE_VERSION */
                    arr[i].vData.vt = VT_UI4;
                    arr[i].vData.ulVal = __atomic_load_n(&p_->dc_version_, __ATOMIC_ACQUIRE);
                }
            }
            *prgInfo = arr;
            return S_OK;
        }
        HRESULT WINAPI SetInfo(ULONG cInfo, DCINFO_ prgInfo[]) override
        {
            if (cInfo == 0) return S_OK;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cInfo, sizeof(DCINFO_), &bytes)) return E_INVALIDARG;
            if (!prgInfo || !tt_mem_readable(prgInfo, bytes)) return E_INVALIDARG;
            bool err = false;
            for (ULONG i = 0; i < cInfo; i++) {
                if (prgInfo[i].eInfoType == 1) {
                    if (prgInfo[i].vData.vt == VT_UI4)
                        __atomic_store_n(&p_->dc_version_, prgInfo[i].vData.ulVal, __ATOMIC_RELEASE);
                    else
                        err = true;
                }
            }
            return err ? (HRESULT)0x00040EDA /* DB_S_ERRORSOCCURRED */ : S_OK;
        }
    };

    DCInfoTearOff dcinfo_{ this };

    static int dbtype_idx(DBTYPE_ t)
    {
        switch (t) {
        case 0: return 0;   case 1: return 1;   case 2: return 2;   case 3: return 3;
        case 4: return 4;   case 5: return 5;   case 6: return 6;   case 7: return 7;
        case 8: return 8;   case 9: return 9;   case 10: return 10; case 11: return 11;
        case 12: return 12; case 13: return 13; case 14: return 14; case 16: return 15;
        case 17: return 16; case 18: return 17; case 19: return 18; case 20: return 19;
        case 21: return 20; case 72: return 21; case 128: return 22; case 129: return 23;
        case 130: return 24; case 131: return 25; case 132: return 26; case 133: return 27;
        case 134: return 28; case 135: return 29; case 64: return 30;
        default: return -1;
        }
    }
    static bool can_convert_types(DBTYPE_ src, DBTYPE_ dst)
    {
        static const DWORD kMatrix[31] = {
            0x63bfd9ffu, 0x40001002u, 0x3b9fd9ffu, 0x3bdfd9ffu,
            0x3b9fd9ffu, 0x3b9fd9ffu, 0x039fd97fu, 0x799f99bfu,
            0x7bffd9ffu, 0x7bffffffu, 0x01001500u, 0x039fd9ffu,
            0x7bffffffu, 0x00003203u, 0x3b9fd97fu, 0x3b9fd9ffu,
            0x3b9fd9ffu, 0x3b9fd9ffu, 0x3bdfd9ffu, 0x43dfd97fu,
            0x43dfd97fu, 0x01e01103u, 0x01fc110bu, 0x7bffd9ffu,
            0x7bffd9ffu, 0x039fd97fu, 0x00000000u, 0x79801183u,
            0x79801183u, 0x79801183u, 0x79981183u,
        };
        if ((src & 0x1000) || (dst & 0x1000)) return false; /* DBTYPE_VECTOR */
        bool sa = (src & 0x2000) != 0, da = (dst & 0x2000) != 0;
        bool sr = (src & 0x4000) != 0, dr = (dst & 0x4000) != 0;
        DBTYPE_ sb = src & 0x0FFFu, db = dst & 0x0FFFu;
        auto is_arr = [](DBTYPE_ t) { return t >= 2 && t <= 19; };
        if (sa || da) {
            if (sr || dr) return false;
            if (sa && da) return is_arr(sb) && sb == db;
            if (sa) return is_arr(sb) && db == 12;
            return is_arr(db) && (sb == 9 || sb == 12);
        }
        if (dr && db != 128 && db != 129 && db != 130) return false;
        int si = dbtype_idx(sb), di = dbtype_idx(db);
        if (si < 0 || di < 0) return false;
        return ((kMatrix[si] >> di) & 1u) != 0;
    }
    static DBLENGTH_ fixed_size(DBTYPE_ t)
    {
        if (t & (0x4000 | 0x2000)) return sizeof(void *);
        switch (t) {
        case 16: case 17: return 1;
        case 2: case 18: case 11: return 2;
        case 3: case 19: case 4: case 10: return 4;
        case 20: case 21: case 5: case 6: case 7: case 64: return 8;
        case 8: case 9: case 13: return sizeof(void *);
        case 12: return sizeof(VARIANT);
        case 14: case 72: case 135: return 16;
        case 131: return 19;
        case 133: case 134: return 6;
        default: return 0;
        }
    }
    static double civil_to_ole_date(int y, unsigned m, unsigned d, unsigned hh, unsigned mm, unsigned ss, unsigned ns)
    {
        int64_t days = tt_days_from_civil(y, (int)m, (int)d) + 25569;
        double frac = ((double)hh * 3600.0 + (double)mm * 60.0 + (double)ss + (double)ns * 1e-9) / 86400.0;
        return days >= 0 ? (double)days + frac : (double)days - frac;
    }
    static bool is_ptr_type(DBTYPE_ t)
    {
        return (t & (0x4000 | 0x2000)) != 0 || t == 8 || t == 9 || t == 13;
    }
    static bool ole_date_valid(double d)
    {
        return std::isfinite(d) && d > -657435.0 && d < 2958466.0;
    }
    static void ole_date_to_ts(double d, DbTs_ *ts)
    {
        int64_t days = (int64_t)trunc(d);
        double frac = fabs(d - (double)days);
        int64_t y64 = 0;
        int mon = 0, day = 0;
        tt_civil_from_days(days - 25569, &y64, &mon, &day);
        int y = (int)y64;
        uint64_t total_sec = (uint64_t)llround(frac * 86400.0);
        if (total_sec >= 86400u) total_sec = 86399u;
        ts->year = (SHORT)y;
        ts->month = (USHORT)mon;
        ts->day = (USHORT)day;
        ts->hour = (USHORT)(total_sec / 3600u);
        ts->minute = (USHORT)((total_sec % 3600u) / 60u);
        ts->second = (USHORT)(total_sec % 60u);
        ts->fraction = 0;
    }
    static bool parse_iso_ts(const std::u16string &w, DbTs_ *ts, bool require_time)
    {
        std::string s;
        s.reserve(w.size());
        for (char16_t c : w) {
            if (c == 0) break;
            if (c > 0x7Fu) return false;
            s.push_back((char)c);
        }
        size_t i = 0;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
        size_t end = s.size();
        while (end > i && (s[end - 1] == ' ' || s[end - 1] == '\t')) end--;
        auto read_u = [&](size_t &p, unsigned min_d, unsigned max_d, unsigned *out) -> bool {
            unsigned v = 0, cnt = 0;
            while (p < end && cnt < max_d && s[p] >= '0' && s[p] <= '9') {
                v = v * 10u + (unsigned)(s[p++] - '0');
                cnt++;
            }
            if (cnt < min_d) return false;
            *out = v;
            return true;
        };
        unsigned y = 0, mo = 0, da = 0, hh = 0, mi = 0, se = 0, ns = 0;
        if (!read_u(i, 4, 4, &y) || i >= end || s[i++] != '-') return false;
        if (!read_u(i, 1, 2, &mo) || i >= end || s[i++] != '-') return false;
        if (!read_u(i, 1, 2, &da) || mo < 1 || mo > 12 || da < 1 || da > 31) return false;
        if (i < end) {
            if (s[i] != ' ' && s[i] != 'T') return false;
            i++;
            if (!read_u(i, 1, 2, &hh) || i >= end || s[i++] != ':') return false;
            if (!read_u(i, 1, 2, &mi) || i >= end || s[i++] != ':') return false;
            if (!read_u(i, 1, 2, &se) || hh > 23 || mi > 59 || se > 59) return false;
            if (i < end) {
                if (s[i++] != '.') return false;
                unsigned scale = 100000000u, cnt = 0;
                while (i < end && s[i] >= '0' && s[i] <= '9') {
                    if (scale) { ns += (unsigned)(s[i] - '0') * scale; scale /= 10u; }
                    i++; cnt++;
                }
                if (!cnt) return false;
            }
        } else if (require_time) {
            /* ISO date without time is allowed for DBTIMESTAMP too (00:00:00) */
        }
        if (i != end) return false;
        ts->year = (SHORT)y; ts->month = (USHORT)mo; ts->day = (USHORT)da;
        ts->hour = (USHORT)hh; ts->minute = (USHORT)mi; ts->second = (USHORT)se;
        ts->fraction = ns;
        return true;
    }
    static bool parse_guid_u16(const std::u16string &in, GUID *g)
    {
        size_t nlen = in.size();
        while (nlen > 0 && in[nlen - 1] == 0) nlen--;
        return tt_guid_parse_w(in.data(), nlen, g, TT_GUID_BRACED_ONLY);
    }
    static double dec_to_double(const DECIMAL_ &d)
    {
        double v = (double)d.Hi32 * 18446744073709551616.0 + (double)d.Lo64;
        for (BYTE s = 0; s < d.scale; s++) v /= 10.0;
        return (d.sign & 0x80) ? -v : v;
    }
    static double num_to_double(const DbNum_ &n)
    {
        uint64_t lo = 0, hi = 0;
        memcpy(&lo, n.val, 8);
        memcpy(&hi, n.val + 8, 8);
        double v = (double)hi * 18446744073709551616.0 + (double)lo;
        for (BYTE s = 0; s < n.scale; s++) v /= 10.0;
        return n.sign ? v : -v;
    }
    static HRESULT read_src_wstr(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, void *pSrc, DWORD dwFlags, std::u16string *out)
    {
        out->clear();
        bool nts = (dwFlags & 2u /* DBDATACONVERT_LENGTHFROMNTS */) != 0;
        if (wSrcType == 8 /* BSTR */) {
            if (!pSrc || !tt_mem_readable(pSrc, sizeof(BSTR))) return E_INVALIDARG;
            BSTR sb = nullptr; memcpy(&sb, pSrc, sizeof(BSTR));
            if (!sb) return S_OK;
            if ((uintptr_t)sb < sizeof(UINT) || !tt_mem_readable((const BYTE *)sb - sizeof(UINT), sizeof(UINT)))
                return E_INVALIDARG;
            UINT slen = tt_SysStringLen(sb);
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)slen, sizeof(WCHAR), &bytes) || (bytes && !tt_mem_readable(sb, bytes)))
                return E_INVALIDARG;
            out->assign((const char16_t *)sb, slen);
            return S_OK;
        }
        if (wSrcType == 130 /* WSTR */) {
            if (!pSrc) return E_INVALIDARG;
            size_t wlen = 0;
            if (nts || cbSrcLength == 0) {
                if (!tt_safe_strnlen((const WCHAR *)pSrc, 2, 65536, &wlen)) return E_INVALIDARG;
            } else {
                wlen = cbSrcLength / sizeof(WCHAR);
                if (wlen > (size_t)(UINT_MAX / sizeof(WCHAR))) return E_INVALIDARG;
                if (wlen && !tt_mem_readable(pSrc, wlen * sizeof(WCHAR))) return E_INVALIDARG;
            }
            out->assign((const char16_t *)pSrc, wlen);
            return S_OK;
        }
        if (wSrcType == 129 /* STR */) {
            if (!pSrc) return E_INVALIDARG;
            size_t len = 0;
            if (nts || cbSrcLength == 0) {
                if (!tt_safe_strnlen((const char *)pSrc, 1, 65536, &len)) return E_INVALIDARG;
            } else {
                len = cbSrcLength;
                if (len > (size_t)INT_MAX || !tt_mem_readable(pSrc, len)) return E_INVALIDARG;
            }
            if (!len) return S_OK;
            int wlen = tt_acp_to_utf16((const char *)pSrc, (int)len, nullptr, 0);
            if (wlen < 0) return E_INVALIDARG;
            if (!wlen) return S_OK;
            out->resize((size_t)wlen);
            int wr = tt_acp_to_utf16((const char *)pSrc, (int)len, (WCHAR *)out->data(), wlen);
            if (wr < 0) return E_INVALIDARG;
            out->resize((size_t)wr);
            return S_OK;
        }
        return (HRESULT)0x80040E1D;
    }
    static HRESULT format_src_wstr(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, void *pSrc, DWORD dwFlags, std::u16string *out)
    {
        out->clear();
        auto set_ascii = [&](const char *s) -> HRESULT {
            out->clear();
            while (*s) out->push_back((char16_t)(unsigned char)*s++);
            return S_OK;
        };
        if (wSrcType == 0 /* EMPTY */) return S_OK;
        if (wSrcType == 8 || wSrcType == 129 || wSrcType == 130)
            return read_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, out);
        char buf[96];
        switch (wSrcType) {
        case 16: { int8_t v; if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; memcpy(&v, pSrc, 1); snprintf(buf, sizeof buf, "%d", (int)v); return set_ascii(buf); }
        case 2:  { int16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); snprintf(buf, sizeof buf, "%d", (int)v); return set_ascii(buf); }
        case 3:  { int32_t v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); snprintf(buf, sizeof buf, "%d", v); return set_ascii(buf); }
        case 20: { int64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); snprintf(buf, sizeof buf, "%lld", (long long)v); return set_ascii(buf); }
        case 17: { uint8_t v; if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; memcpy(&v, pSrc, 1); snprintf(buf, sizeof buf, "%u", (unsigned)v); return set_ascii(buf); }
        case 18: { uint16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); snprintf(buf, sizeof buf, "%u", (unsigned)v); return set_ascii(buf); }
        case 19: { uint32_t v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); snprintf(buf, sizeof buf, "%u", v); return set_ascii(buf); }
        case 21: { uint64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); snprintf(buf, sizeof buf, "%llu", (unsigned long long)v); return set_ascii(buf); }
        case 4:  { float v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); snprintf(buf, sizeof buf, "%.7g", (double)v); return set_ascii(buf); }
        case 5:  { double v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); snprintf(buf, sizeof buf, "%.15g", v); return set_ascii(buf); }
        case 6: { /* DBTYPE_CY */
            int64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG;
            memcpy(&v, pSrc, 8);
            bool neg = v < 0;
            uint64_t u = neg ? (uint64_t)(-(v + 1)) + 1ULL : (uint64_t)v;
            uint64_t whole = u / 10000ULL, frac = u % 10000ULL;
            if (!frac) snprintf(buf, sizeof buf, "%s%llu", neg ? "-" : "", (unsigned long long)whole);
            else {
                snprintf(buf, sizeof buf, "%s%llu.%04llu", neg ? "-" : "", (unsigned long long)whole, (unsigned long long)frac);
                size_t l = strlen(buf);
                while (l > 0 && buf[l - 1] == '0') buf[--l] = 0;
            }
            return set_ascii(buf);
        }
        case 11: { int16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); return set_ascii(v ? "True" : "False"); }
        case 72: { /* DBTYPE_GUID */
            GUID g; if (!pSrc || !tt_mem_readable(pSrc, sizeof(GUID))) return E_INVALIDARG;
            memcpy(&g, pSrc, sizeof(GUID));
            tt_guid_format_a(g, buf, sizeof buf, true, true);
            return set_ascii(buf);
        }
        case 128: { /* DBTYPE_BYTES -> uppercase hex */
            if (!cbSrcLength) return S_OK;
            if (cbSrcLength > (DBLENGTH_)(INT_MAX / 2) || !pSrc || !tt_mem_readable(pSrc, cbSrcLength)) return E_INVALIDARG;
            static const char kHex[] = "0123456789ABCDEF";
            out->reserve((size_t)cbSrcLength * 2);
            const BYTE *b = (const BYTE *)pSrc;
            for (DBLENGTH_ i = 0; i < cbSrcLength; i++) {
                out->push_back((char16_t)kHex[b[i] >> 4]);
                out->push_back((char16_t)kHex[b[i] & 0xF]);
            }
            return S_OK;
        }
        case 133: { /* DBTYPE_DBDATE */
            DbDate_ d; if (!pSrc || !tt_mem_readable(pSrc, sizeof(d))) return E_INVALIDARG;
            memcpy(&d, pSrc, sizeof(d));
            snprintf(buf, sizeof buf, "%04d-%02u-%02u", (int)d.year, (unsigned)d.month, (unsigned)d.day);
            return set_ascii(buf);
        }
        case 134: { /* DBTYPE_DBTIME */
            DbTime_ t; if (!pSrc || !tt_mem_readable(pSrc, sizeof(t))) return E_INVALIDARG;
            memcpy(&t, pSrc, sizeof(t));
            snprintf(buf, sizeof buf, "%02u:%02u:%02u", (unsigned)t.hour, (unsigned)t.minute, (unsigned)t.second);
            return set_ascii(buf);
        }
        case 135: { /* DBTYPE_DBTIMESTAMP */
            DbTs_ ts; if (!pSrc || !tt_mem_readable(pSrc, sizeof(ts))) return E_INVALIDARG;
            memcpy(&ts, pSrc, sizeof(ts));
            if (ts.fraction)
                snprintf(buf, sizeof buf, "%04d-%02u-%02u %02u:%02u:%02u.%09u",
                         (int)ts.year, (unsigned)ts.month, (unsigned)ts.day,
                         (unsigned)ts.hour, (unsigned)ts.minute, (unsigned)ts.second, (unsigned)ts.fraction);
            else
                snprintf(buf, sizeof buf, "%04d-%02u-%02u %02u:%02u:%02u",
                         (int)ts.year, (unsigned)ts.month, (unsigned)ts.day,
                         (unsigned)ts.hour, (unsigned)ts.minute, (unsigned)ts.second);
            return set_ascii(buf);
        }
        case 7: { /* DBTYPE_DATE */
            double d; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG;
            memcpy(&d, pSrc, 8);
            if (!ole_date_valid(d)) return (HRESULT)0x80040E57; /* DB_E_DATAOVERFLOW */
            DbTs_ ts; ole_date_to_ts(d, &ts);
            snprintf(buf, sizeof buf, "%04d-%02u-%02u %02u:%02u:%02u",
                     (int)ts.year, (unsigned)ts.month, (unsigned)ts.day,
                     (unsigned)ts.hour, (unsigned)ts.minute, (unsigned)ts.second);
            return set_ascii(buf);
        }
        case 14: { DECIMAL_ d; if (!pSrc || !tt_mem_readable(pSrc, sizeof(d))) return E_INVALIDARG; memcpy(&d, pSrc, sizeof(d)); snprintf(buf, sizeof buf, "%.15g", dec_to_double(d)); return set_ascii(buf); }
        case 131: { DbNum_ n; if (!pSrc || !tt_mem_readable(pSrc, sizeof(n))) return E_INVALIDARG; memcpy(&n, pSrc, sizeof(n)); snprintf(buf, sizeof buf, "%.15g", num_to_double(n)); return set_ascii(buf); }
        default: break;
        }
        return (HRESULT)0x80040E1D;
    }
    struct NumVal {
        bool is_signed_int = false;
        bool is_unsigned_int = false;
        bool is_float = false;
        int64_t si = 0;
        uint64_t ui = 0;
        double d = 0.0;
    };
    static HRESULT read_src_num(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, void *pSrc, DWORD dwFlags, NumVal *nv)
    {
        *nv = {};
        switch (wSrcType) {
        case 0:  nv->is_signed_int = true; nv->si = 0; return S_OK;
        case 16: { int8_t v; if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; memcpy(&v, pSrc, 1); nv->is_signed_int = true; nv->si = v; return S_OK; }
        case 2:  { int16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); nv->is_signed_int = true; nv->si = v; return S_OK; }
        case 3:  { int32_t v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); nv->is_signed_int = true; nv->si = v; return S_OK; }
        case 20: { int64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); nv->is_signed_int = true; nv->si = v; return S_OK; }
        case 17: { uint8_t v; if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; memcpy(&v, pSrc, 1); nv->is_unsigned_int = true; nv->ui = v; return S_OK; }
        case 18: { uint16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); nv->is_unsigned_int = true; nv->ui = v; return S_OK; }
        case 19: { uint32_t v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); nv->is_unsigned_int = true; nv->ui = v; return S_OK; }
        case 21: { uint64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); nv->is_unsigned_int = true; nv->ui = v; return S_OK; }
        case 11: { int16_t v; if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; memcpy(&v, pSrc, 2); nv->is_signed_int = true; nv->si = v ? -1 : 0; return S_OK; }
        case 4:  { float v; if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; memcpy(&v, pSrc, 4); nv->is_float = true; nv->d = (double)v; return S_OK; }
        case 5:
        case 7:  { double v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); nv->is_float = true; nv->d = v; return S_OK; }
        case 6:  { int64_t v; if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; memcpy(&v, pSrc, 8); nv->is_float = true; nv->d = (double)v / 10000.0; return S_OK; }
        case 14: { DECIMAL_ d; if (!pSrc || !tt_mem_readable(pSrc, sizeof(d))) return E_INVALIDARG; memcpy(&d, pSrc, sizeof(d)); nv->is_float = true; nv->d = dec_to_double(d); return S_OK; }
        case 131: { DbNum_ n; if (!pSrc || !tt_mem_readable(pSrc, sizeof(n))) return E_INVALIDARG; memcpy(&n, pSrc, sizeof(n)); nv->is_float = true; nv->d = num_to_double(n); return S_OK; }
        case 8: case 129: case 130: {
            std::u16string w;
            HRESULT hr = read_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
            if (hr < 0) return hr;
            std::string s;
            for (char16_t c : w) {
                if (c == 0) break;
                if (c > 0x7Fu) return (HRESULT)0x80020005; /* DISP_E_TYPEMISMATCH */
                s.push_back((char)c);
            }
            const char *p = s.c_str();
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) return (HRESULT)0x80020005;
            char *ep = nullptr;
            errno = 0;
            double dv = strtod(p, &ep);
            if (ep == p) return (HRESULT)0x80020005;
            while (*ep == ' ' || *ep == '\t') ep++;
            if (*ep) return (HRESULT)0x80020005;
            if (errno == ERANGE || !std::isfinite(dv)) return (HRESULT)0x80040E57; /* DB_E_DATAOVERFLOW */
            nv->is_float = true; nv->d = dv;
            return S_OK;
        }
        default: break;
        }
        return (HRESULT)0x80040E1D;
    }
    static bool num_to_i64(const NumVal &nv, int64_t *out, bool *overflow)
    {
        *overflow = false;
        if (nv.is_signed_int) { *out = nv.si; return true; }
        if (nv.is_unsigned_int) {
            if (nv.ui > (uint64_t)INT64_MAX) { *overflow = true; return false; }
            *out = (int64_t)nv.ui; return true;
        }
        double r = nearbyint(nv.d);
        if (!std::isfinite(r) || r < -9223372036854775808.0 || r >= 9223372036854775808.0) { *overflow = true; return false; }
        *out = (int64_t)r;
        return true;
    }
    static bool num_to_u64(const NumVal &nv, uint64_t *out, bool *neg, bool *overflow)
    {
        *neg = false; *overflow = false;
        if (nv.is_unsigned_int) { *out = nv.ui; return true; }
        if (nv.is_signed_int) {
            if (nv.si < 0) { *neg = true; return false; }
            *out = (uint64_t)nv.si; return true;
        }
        double r = nearbyint(nv.d);
        if (!std::isfinite(r)) { *overflow = true; return false; }
        if (r < 0.0) { *neg = true; return false; }
        if (r >= 18446744073709551616.0) { *overflow = true; return false; }
        *out = (uint64_t)r;
        return true;
    }
    static HRESULT convert_to_numeric(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                      void *pSrc, void *pDst, DBSTATUS_ *pdbsDstStatus,
                                      BYTE bPrecision, BYTE bScale, DWORD dwFlags)
    {
        if (!pDst || !tt_mem_writable(pDst, sizeof(DbNum_))) return E_INVALIDARG;
        if (bScale > 38) {
            if (pdbsDstStatus) *pdbsDstStatus = 6;
            if (pcbDstLength) *pcbDstLength = sizeof(DbNum_);
            return (HRESULT)0x80040E57;
        }
        DbNum_ num{};
        num.precision = bPrecision ? bPrecision : 38;
        num.scale = bScale;
        if (wSrcType == 8 || wSrcType == 129 || wSrcType == 130) {
            std::u16string w;
            HRESULT hr = read_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
            if (hr < 0) return hr;
            std::string s;
            for (char16_t c : w) {
                if (c == 0) break;
                if (c > 0x7Fu) { if (pdbsDstStatus) *pdbsDstStatus = 2; return (HRESULT)0x80020005; }
                s.push_back((char)c);
            }
            size_t i = 0;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            bool neg = false;
            if (i < s.size() && (s[i] == '-' || s[i] == '+')) { neg = (s[i] == '-'); i++; }
            std::string digits;
            int frac_digits = -1;
            while (i < s.size() && ((s[i] >= '0' && s[i] <= '9') || (s[i] == '.' && frac_digits < 0))) {
                if (s[i] == '.') frac_digits = 0;
                else {
                    if (frac_digits < 0) digits.push_back(s[i]);
                    else if (frac_digits < (int)bScale) { digits.push_back(s[i]); frac_digits++; }
                }
                i++;
            }
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
            if (i != s.size() || digits.empty()) {
                if (pdbsDstStatus) *pdbsDstStatus = 2;
                return (HRESULT)0x80020005;
            }
            int need_zeros = (int)bScale - (frac_digits < 0 ? 0 : frac_digits);
            for (int z = 0; z < need_zeros; z++) digits.push_back('0');
            /* convert decimal digits string to 128-bit little-endian num.val[16] */
            for (char ch : digits) {
                unsigned carry = (unsigned)(ch - '0');
                for (int b = 0; b < 16; b++) {
                    unsigned cur = (unsigned)num.val[b] * 10u + carry;
                    num.val[b] = (BYTE)(cur & 0xFFu);
                    carry = cur >> 8;
                }
                if (carry) {
                    if (pdbsDstStatus) *pdbsDstStatus = 6;
                    if (pcbDstLength) *pcbDstLength = sizeof(DbNum_);
                    return (HRESULT)0x80040E57;
                }
            }
            num.sign = neg ? 0 : 1;
        } else {
            NumVal nv;
            HRESULT hr = read_src_num(wSrcType, cbSrcLength, pSrc, dwFlags, &nv);
            if (hr < 0) return hr;
            bool neg = false;
            uint64_t mag = 0;
            if (nv.is_signed_int) {
                neg = nv.si < 0;
                mag = neg ? (uint64_t)(-(nv.si + 1)) + 1ULL : (uint64_t)nv.si;
            } else if (nv.is_unsigned_int) {
                mag = nv.ui;
            } else {
                if (!std::isfinite(nv.d)) { if (pdbsDstStatus) *pdbsDstStatus = 6; return (HRESULT)0x80040E57; }
                neg = nv.d < 0.0;
                double v = fabs(nv.d);
                for (BYTE sc = 0; sc < bScale; sc++) v *= 10.0;
                v = trunc(v);
                if (v >= 18446744073709551616.0) { if (pdbsDstStatus) *pdbsDstStatus = 6; return (HRESULT)0x80040E57; }
                mag = (uint64_t)v;
            }
            num.sign = neg ? 0 : 1;
            memcpy(num.val, &mag, 8);
            if (!nv.is_float && bScale > 0) {
                for (BYTE sc = 0; sc < bScale; sc++) {
                    unsigned carry = 0;
                    for (int b = 0; b < 16; b++) {
                        unsigned cur = (unsigned)num.val[b] * 10u + carry;
                        num.val[b] = (BYTE)(cur & 0xFFu);
                        carry = cur >> 8;
                    }
                    if (carry) {
                        if (pdbsDstStatus) *pdbsDstStatus = 6;
                        if (pcbDstLength) *pcbDstLength = sizeof(DbNum_);
                        return (HRESULT)0x80040E57;
                    }
                }
            }
        }
        memcpy(pDst, &num, sizeof(num));
        if (pcbDstLength) *pcbDstLength = sizeof(DbNum_);
        if (pdbsDstStatus) *pdbsDstStatus = 0;
        return S_OK;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDataConvert_) {
            AddRef(); *out = static_cast<IDataConvert_ *>(this); return S_OK;
        }
        if (*riid == IID_IDCInfo_) {
            AddRef(); *out = static_cast<IDCInfo_ *>(&dcinfo_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IDataConvert_ *>(this), *riid, out);
    }
    static HRESULT convert_to_bstr(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                   void *pSrc, void *pDst, DBLENGTH_ cbDstMaxLength, DBSTATUS_ *pdbsDstStatus,
                                   DWORD dwFlags = 0)
    {
        (void)cbDstMaxLength; /* fixed-length DBTYPE_BSTR ignores cbDstMaxLength per OLE DB spec */
        if (wSrcType == 1 /* DBTYPE_NULL */) {
            if (pdbsDstStatus) *pdbsDstStatus = 1; /* DBSTATUS_E_BADACCESSOR */
            return (HRESULT)0x80040E1D; /* DB_E_UNSUPPORTEDCONVERSION */
        }
        if (!pDst || !tt_mem_writable(pDst, sizeof(BSTR))) return E_INVALIDARG;
        std::u16string w;
        HRESULT hr = format_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
        if (hr < 0) { if (hr == (HRESULT)0x80040E57 && pdbsDstStatus) *pdbsDstStatus = 6; return hr; }
        BSTR b = tt_SysAllocStringLen((const WCHAR *)w.data(), (UINT)w.size());
        if (!b) return E_OUTOFMEMORY;
        memcpy(pDst, &b, sizeof(BSTR));
        if (pcbDstLength) *pcbDstLength = sizeof(BSTR);
        if (pdbsDstStatus) *pdbsDstStatus = 0;
        return S_OK;
    }
    static HRESULT convert_to_byref_wstr(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                         void *pSrc, void *pDst, DBSTATUS_ *pdbsDstStatus, DWORD dwFlags = 0)
    {
        if (wSrcType == 1 /* DBTYPE_NULL */) {
            if (pdbsDstStatus) *pdbsDstStatus = 1; /* DBSTATUS_E_BADACCESSOR */
            return (HRESULT)0x80040E1D; /* DB_E_UNSUPPORTEDCONVERSION */
        }
        if (!pDst || !tt_mem_writable(pDst, sizeof(WCHAR *))) return E_INVALIDARG;
        BSTR tmp = nullptr;
        DBLENGTH_ blen = 0;
        DBSTATUS_ bst = 0;
        HRESULT hr = convert_to_bstr(wSrcType, cbSrcLength, &blen, pSrc, &tmp, sizeof(BSTR), &bst, dwFlags);
        if (hr < 0) {
            if (pdbsDstStatus) *pdbsDstStatus = bst ? bst : 1;
            return hr;
        }
        if (bst == 3 /* DBSTATUS_S_ISNULL */) {
            if (tmp) tt_SysFreeString(tmp);
            if (pdbsDstStatus) *pdbsDstStatus = 3;
            return S_OK;
        }
        UINT slen = tmp ? tt_SysStringLen(tmp) : 0;
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add((size_t)slen, (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) {
            if (tmp) tt_SysFreeString(tmp);
            return E_OUTOFMEMORY;
        }
        WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!out) {
            if (tmp) tt_SysFreeString(tmp);
            return E_OUTOFMEMORY;
        }
        if (slen && tmp) memcpy(out, tmp, (size_t)slen * sizeof(WCHAR));
        out[slen] = 0;
        if (tmp) tt_SysFreeString(tmp);
        memcpy(pDst, &out, sizeof(WCHAR *));
        if (pcbDstLength) *pcbDstLength = (DBLENGTH_)slen * sizeof(WCHAR);
        if (pdbsDstStatus) *pdbsDstStatus = 0;
        return S_OK;
    }
    static HRESULT convert_to_byref_str(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                        void *pSrc, void *pDst, DBSTATUS_ *pdbsDstStatus, DWORD dwFlags = 0)
    {
        if (wSrcType == 1 /* DBTYPE_NULL */) {
            if (pdbsDstStatus) *pdbsDstStatus = 1; /* DBSTATUS_E_BADACCESSOR */
            return (HRESULT)0x80040E1D; /* DB_E_UNSUPPORTEDCONVERSION */
        }
        if (!pDst || !tt_mem_writable(pDst, sizeof(char *))) return E_INVALIDARG;
        if (wSrcType == 129 /* DBTYPE_STR */) {
            if (!pSrc) return E_INVALIDARG;
            size_t len = cbSrcLength;
            if ((dwFlags & 2u) /* DBDATACONVERT_LENGTHFROMNTS */ || len == 0) {
                if (!tt_safe_strnlen((const char *)pSrc, 1, 65536, &len)) return E_INVALIDARG;
            } else {
                if (len > (size_t)INT_MAX || !tt_mem_readable(pSrc, len)) return E_INVALIDARG;
            }
            size_t alloc_sz = 0;
            if (!tt::checked_add(len, (size_t)1, &alloc_sz)) return E_OUTOFMEMORY;
            char *out = (char *)tt_CoTaskMemAlloc(alloc_sz);
            if (!out) return E_OUTOFMEMORY;
            if (len) memcpy(out, pSrc, len);
            out[len] = 0;
            memcpy(pDst, &out, sizeof(char *));
            if (pcbDstLength) *pcbDstLength = (DBLENGTH_)len;
            if (pdbsDstStatus) *pdbsDstStatus = 0;
            return S_OK;
        }
        BSTR tmp = nullptr;
        DBLENGTH_ blen = 0;
        DBSTATUS_ bst = 0;
        HRESULT hr = convert_to_bstr(wSrcType, cbSrcLength, &blen, pSrc, &tmp, sizeof(BSTR), &bst, dwFlags);
        if (hr < 0) {
            if (pdbsDstStatus) *pdbsDstStatus = bst ? bst : 1;
            return hr;
        }
        if (bst == 3 /* DBSTATUS_S_ISNULL */) {
            if (tmp) tt_SysFreeString(tmp);
            if (pdbsDstStatus) *pdbsDstStatus = 3;
            return S_OK;
        }
        UINT slen = tmp ? tt_SysStringLen(tmp) : 0;
        int alen = slen ? tt_utf16_to_acp(tmp, (int)slen, nullptr, 0) : 0;
        if (alen < 0) {
            if (tmp) tt_SysFreeString(tmp);
            return E_INVALIDARG;
        }
        size_t alloc_sz = 0;
        if (!tt::checked_add((size_t)alen, (size_t)1, &alloc_sz)) {
            if (tmp) tt_SysFreeString(tmp);
            return E_OUTOFMEMORY;
        }
        char *out = (char *)tt_CoTaskMemAlloc(alloc_sz);
        if (!out) {
            if (tmp) tt_SysFreeString(tmp);
            return E_OUTOFMEMORY;
        }
        if (alen > 0 && tmp) {
            int written = tt_utf16_to_acp(tmp, (int)slen, out, alen);
            if (written < 0) {
                tt_CoTaskMemFree(out);
                tt_SysFreeString(tmp);
                return E_INVALIDARG;
            }
            alen = written;
        }
        out[alen] = 0;
        if (tmp) tt_SysFreeString(tmp);
        memcpy(pDst, &out, sizeof(char *));
        if (pcbDstLength) *pcbDstLength = (DBLENGTH_)alen;
        if (pdbsDstStatus) *pdbsDstStatus = 0;
        return S_OK;
    }
    static HRESULT convert_to_byref_bytes(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                          void *pSrc, void *pDst, DBSTATUS_ *pdbsDstStatus)
    {
        if (wSrcType != 128 /* DBTYPE_BYTES */) {
            if (pdbsDstStatus) *pdbsDstStatus = 1;
            return (HRESULT)0x80040E1D;
        }
        if (!pDst || !tt_mem_writable(pDst, sizeof(BYTE *))) return E_INVALIDARG;
        if (cbSrcLength && (!pSrc || !tt_mem_readable(pSrc, cbSrcLength))) return E_INVALIDARG;
        BYTE *out = (BYTE *)tt_CoTaskMemAlloc(cbSrcLength ? (size_t)cbSrcLength : 1);
        if (!out) return E_OUTOFMEMORY;
        if (cbSrcLength) memcpy(out, pSrc, cbSrcLength);
        memcpy(pDst, &out, sizeof(BYTE *));
        if (pcbDstLength) *pcbDstLength = cbSrcLength;
        if (pdbsDstStatus) *pdbsDstStatus = 0;
        return S_OK;
    }
    static HRESULT convert_to_variant(DBTYPE_ wSrcType, DBLENGTH_ cbSrcLength, DBLENGTH_ *pcbDstLength,
                                      void *pSrc, void *pDst, DBSTATUS_ *pdbsDstStatus, DWORD dwFlags = 0)
    {
        if (!pDst || !tt_mem_writable(pDst, sizeof(VARIANT))) return E_INVALIDARG;
        VARIANT v;
        tt_VariantInit(&v);
        auto finish = [&]() -> HRESULT {
            memcpy(pDst, &v, sizeof(VARIANT));
            if (pcbDstLength) *pcbDstLength = sizeof(VARIANT);
            if (pdbsDstStatus) *pdbsDstStatus = 0;
            return S_OK;
        };
        switch (wSrcType) {
        case 0: /* DBTYPE_EMPTY */ return finish();
        case 12: { /* DBTYPE_VARIANT: probed deep copy */
            HRESULT hr = safe_copy_variant_ind((const VARIANT *)pSrc, &v);
            if (hr < 0) { if (pdbsDstStatus) *pdbsDstStatus = 1; return hr; }
            return finish();
        }
        case 16: /* DBTYPE_I1 */ if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; v.vt = VT_I1; memcpy(&v.cVal, pSrc, 1); return finish();
        case 2:  /* DBTYPE_I2 */ if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; v.vt = VT_I2; memcpy(&v.iVal, pSrc, 2); return finish();
        case 3:  /* DBTYPE_I4 */ if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; v.vt = VT_I4; memcpy(&v.lVal, pSrc, 4); return finish();
        case 17: /* DBTYPE_UI1 */ if (!pSrc || !tt_mem_readable(pSrc, 1)) return E_INVALIDARG; v.vt = VT_UI1; memcpy(&v.bVal, pSrc, 1); return finish();
        case 18: /* DBTYPE_UI2 */ if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; v.vt = VT_UI2; memcpy(&v.uiVal, pSrc, 2); return finish();
        case 19: /* DBTYPE_UI4 */ if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; v.vt = VT_UI4; memcpy(&v.ulVal, pSrc, 4); return finish();
        case 4:  /* DBTYPE_R4 */ if (!pSrc || !tt_mem_readable(pSrc, 4)) return E_INVALIDARG; v.vt = VT_R4; memcpy(&v.fltVal, pSrc, 4); return finish();
        case 5:  /* DBTYPE_R8 */ if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; v.vt = VT_R8; memcpy(&v.dblVal, pSrc, 8); return finish();
        case 6:  /* DBTYPE_CY */ if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; v.vt = VT_CY; memcpy(&v.cyVal, pSrc, 8); return finish();
        case 7:  /* DBTYPE_DATE */ if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG; v.vt = VT_DATE; memcpy(&v.date, pSrc, 8); return finish();
        case 11: /* DBTYPE_BOOL */ if (!pSrc || !tt_mem_readable(pSrc, 2)) return E_INVALIDARG; v.vt = VT_BOOL; memcpy(&v.boolVal, pSrc, 2); return finish();
        case 20: { /* DBTYPE_I8 -> VT_DECIMAL per OLE DB spec */
            if (!pSrc || !tt_mem_readable(pSrc, 8)) return E_INVALIDARG;
            int64_t val = 0; memcpy(&val, pSrc, 8);
            memset(&v, 0, sizeof(v));
            v.decVal.scale = 0;
            v.decVal.sign = val < 0 ? 0x80 : 0;
            v.decVal.Hi32 = 0;
            v.decVal.Lo64 = val < 0 ? (ULONGLONG)(-(val + 1)) + 1ULL : (ULONGLONG)val;
            v.vt = VT_DECIMAL;
            return finish();
        }
        case 8: case 129: case 130: { /* DBTYPE_BSTR / DBTYPE_STR / DBTYPE_WSTR -> VT_BSTR */
            BSTR b = nullptr; DBLENGTH_ bl = 0; DBSTATUS_ bst = 0;
            HRESULT hr = convert_to_bstr(wSrcType, cbSrcLength, &bl, pSrc, &b, sizeof(BSTR), &bst, dwFlags);
            if (hr < 0) { if (pdbsDstStatus) *pdbsDstStatus = bst ? bst : 1; return hr; }
            v.vt = VT_BSTR; v.bstrVal = b;
            return finish();
        }
        case 128: { /* DBTYPE_BYTES -> VT_ARRAY | VT_UI1 */
            if (cbSrcLength > (DBLENGTH_)UINT_MAX) return E_INVALIDARG;
            if (cbSrcLength && (!pSrc || !tt_mem_readable(pSrc, cbSrcLength))) return E_INVALIDARG;
            using fn_create_vec = SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG);
            using fn_access = HRESULT (WINAPI *)(SAFEARRAY *, void **);
            using fn_unaccess = HRESULT (WINAPI *)(SAFEARRAY *);
            using fn_destroy = HRESULT (WINAPI *)(SAFEARRAY *);
            auto create_vec = lookup_fn<fn_create_vec>("oleaut32", "SafeArrayCreateVector");
            auto access = lookup_fn<fn_access>("oleaut32", "SafeArrayAccessData");
            auto unaccess = lookup_fn<fn_unaccess>("oleaut32", "SafeArrayUnaccessData");
            auto destroy = lookup_fn<fn_destroy>("oleaut32", "SafeArrayDestroy");
            if (!create_vec || !access || !unaccess) return E_FAIL;
            SAFEARRAY *sa = create_vec(VT_UI1, 0, (ULONG)cbSrcLength);
            if (!sa) return E_OUTOFMEMORY;
            if (cbSrcLength > 0) {
                void *data = nullptr;
                if (access(sa, &data) < 0 || !data) { if (destroy) destroy(sa); return E_OUTOFMEMORY; }
                memcpy(data, pSrc, cbSrcLength);
                unaccess(sa);
            }
            v.vt = (VARTYPE)(VT_ARRAY | VT_UI1);
            v.parray = sa;
            return finish();
        }
        case 133: { /* DBTYPE_DBDATE -> VT_DATE */
            DbDate_ d;
            if (!pSrc || !tt_mem_readable(pSrc, sizeof(d))) return E_INVALIDARG;
            memcpy(&d, pSrc, sizeof(d));
            v.vt = VT_DATE;
            v.date = civil_to_ole_date(d.year, d.month, d.day, 0, 0, 0, 0);
            return finish();
        }
        case 135: { /* DBTYPE_DBTIMESTAMP -> VT_DATE */
            DbTs_ ts;
            if (!pSrc || !tt_mem_readable(pSrc, sizeof(ts))) return E_INVALIDARG;
            memcpy(&ts, pSrc, sizeof(ts));
            v.vt = VT_DATE;
            v.date = civil_to_ole_date(ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, ts.fraction);
            return finish();
        }
        default: break;
        }
        if (pdbsDstStatus) *pdbsDstStatus = 1;
        return (HRESULT)0x80040E1D;
    }
    HRESULT WINAPI DataConvert(DBTYPE_ wSrcType, DBTYPE_ wDstType, DBLENGTH_ cbSrcLength,
                               DBLENGTH_ *pcbDstLength, void *pSrc, void *pDst,
                               DBLENGTH_ cbDstMaxLength, DBSTATUS_ dbsSrcStatus,
                               DBSTATUS_ *pdbsDstStatus, BYTE bPrecision, BYTE bScale, DWORD dwFlags) override
    {
        if (pcbDstLength && !tt_mem_writable(pcbDstLength, sizeof(DBLENGTH_))) return E_INVALIDARG;
        if (pdbsDstStatus && !tt_mem_writable(pdbsDstStatus, sizeof(DBSTATUS_))) return E_INVALIDARG;
        if (dbsSrcStatus == 3 /* DBSTATUS_S_ISNULL */) {
            if ((wDstType == 8 /* DBTYPE_BSTR */ || (wDstType & 0x4000)) && pDst && tt_mem_writable(pDst, sizeof(void *))) {
                void *null_p = nullptr;
                memcpy(pDst, &null_p, sizeof(void *));
            }
            if (pcbDstLength) *pcbDstLength = 0;
            if (pdbsDstStatus) *pdbsDstStatus = 3;
            return S_OK;
        }
        if (!can_convert_types(wSrcType, wDstType)) {
            if (pdbsDstStatus) *pdbsDstStatus = 1; /* DBSTATUS_E_BADACCESSOR */
            return (HRESULT)0x80040E1D; /* DB_E_UNSUPPORTEDCONVERSION */
        }
        /* Unwrap source DBTYPE_BYREF */
        if (wSrcType & 0x4000) {
            if (!pSrc || !tt_mem_readable(pSrc, sizeof(void *))) return E_INVALIDARG;
            void *inner = nullptr;
            memcpy(&inner, pSrc, sizeof(void *));
            pSrc = inner;
            wSrcType &= (DBTYPE_)~0x4000u;
        }
        /* Unwrap DBTYPE_VARIANT when converting to non-VARIANT destinations (or handle VT_NULL) */
        VARIANT sv{};
        if (wSrcType == 12 /* DBTYPE_VARIANT */) {
            if (!pSrc || !tt_mem_readable(pSrc, sizeof(VARIANT))) return E_INVALIDARG;
            memcpy(&sv, pSrc, sizeof(VARIANT));
            if (sv.vt == VT_NULL) {
                if (wDstType == 12 /* DBTYPE_VARIANT */) {
                    if (!pDst || !tt_mem_writable(pDst, sizeof(VARIANT))) return E_INVALIDARG;
                    VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_NULL;
                    memcpy(pDst, &nv, sizeof(VARIANT));
                    if (pcbDstLength) *pcbDstLength = sizeof(VARIANT);
                    if (pdbsDstStatus) *pdbsDstStatus = 3;
                    return S_OK;
                }
                if (pdbsDstStatus) *pdbsDstStatus = 3; /* DBSTATUS_S_ISNULL; dst & pcbDstLength untouched */
                return S_OK;
            }
            if (wDstType == 12 /* DBTYPE_VARIANT */)
                return convert_to_variant(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus, dwFlags);
            if (sv.vt == (VT_ARRAY | VT_UI1) && (wDstType == 128 || wDstType == (0x4000 | 128))) {
                using fn_lbound = HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *);
                using fn_ubound = HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *);
                using fn_access = HRESULT (WINAPI *)(SAFEARRAY *, void **);
                using fn_unaccess = HRESULT (WINAPI *)(SAFEARRAY *);
                auto get_lb = lookup_fn<fn_lbound>("oleaut32", "SafeArrayGetLBound");
                auto get_ub = lookup_fn<fn_ubound>("oleaut32", "SafeArrayGetUBound");
                auto access = lookup_fn<fn_access>("oleaut32", "SafeArrayAccessData");
                auto unaccess = lookup_fn<fn_unaccess>("oleaut32", "SafeArrayUnaccessData");
                if (!sv.parray || !tt_mem_readable(sv.parray, sizeof(SAFEARRAY)) ||
                    !get_lb || !get_ub || !access || !unaccess) return E_FAIL;
                LONG lb = 0, ub = -1;
                if (get_lb(sv.parray, 1, &lb) < 0 || get_ub(sv.parray, 1, &ub) < 0) return E_FAIL;
                int64_t diff = (ub >= lb) ? ((int64_t)ub - (int64_t)lb + 1) : 0;
                if (diff < 0 || (uint64_t)diff > (uint64_t)SIZE_MAX) return E_INVALIDARG;
                DBLENGTH_ nbytes = (DBLENGTH_)diff;
                void *sdata = nullptr;
                if (nbytes && (access(sv.parray, &sdata) < 0 || !sdata)) return E_FAIL;
                HRESULT hr;
                if (wDstType == (0x4000 | 128))
                    hr = convert_to_byref_bytes(128, nbytes, pcbDstLength, sdata, pDst, pdbsDstStatus);
                else
                    hr = DataConvert(128, 128, nbytes, pcbDstLength, sdata, pDst, cbDstMaxLength, 0, pdbsDstStatus, bPrecision, bScale, dwFlags);
                if (nbytes) unaccess(sv.parray);
                return hr;
            }
            switch (sv.vt) {
            case VT_EMPTY:   wSrcType = 0;  pSrc = nullptr; break;
            case VT_I1:      wSrcType = 16; pSrc = &sv.cVal; break;
            case VT_I2:      wSrcType = 2;  pSrc = &sv.iVal; break;
            case VT_I4:      wSrcType = 3;  pSrc = &sv.lVal; break;
            case VT_I8:      wSrcType = 20; pSrc = &sv.llVal; break;
            case VT_UI1:     wSrcType = 17; pSrc = &sv.bVal; break;
            case VT_UI2:     wSrcType = 18; pSrc = &sv.uiVal; break;
            case VT_UI4:     wSrcType = 19; pSrc = &sv.ulVal; break;
            case VT_UI8:     wSrcType = 21; pSrc = &sv.ullVal; break;
            case VT_R4:      wSrcType = 4;  pSrc = &sv.fltVal; break;
            case VT_R8:      wSrcType = 5;  pSrc = &sv.dblVal; break;
            case VT_CY:      wSrcType = 6;  pSrc = &sv.cyVal; break;
            case VT_DATE:    wSrcType = 7;  pSrc = &sv.date; break;
            case VT_BOOL:    wSrcType = 11; pSrc = &sv.boolVal; break;
            case VT_BSTR:    wSrcType = 8;  pSrc = &sv.bstrVal; break;
            case VT_DECIMAL: wSrcType = 14; pSrc = &sv.decVal; break;
            case VT_INT:     wSrcType = 3;  pSrc = &sv.intVal; break;
            case VT_UINT:    wSrcType = 19; pSrc = &sv.uintVal; break;
            default:
                if (pdbsDstStatus) *pdbsDstStatus = 1;
                return (HRESULT)0x80040E1D;
            }
            cbSrcLength = 0;
        }

        if (wDstType == 8 /* DBTYPE_BSTR */)
            return convert_to_bstr(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, cbDstMaxLength, pdbsDstStatus, dwFlags);
        if (wDstType == (0x4000 | 130) /* DBTYPE_BYREF | DBTYPE_WSTR */)
            return convert_to_byref_wstr(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus, dwFlags);
        if (wDstType == (0x4000 | 129) /* DBTYPE_BYREF | DBTYPE_STR */)
            return convert_to_byref_str(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus, dwFlags);
        if (wDstType == (0x4000 | 128) /* DBTYPE_BYREF | DBTYPE_BYTES */)
            return convert_to_byref_bytes(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus);
        if (wDstType == 12 /* DBTYPE_VARIANT */)
            return convert_to_variant(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus, dwFlags);

        /* DBTYPE_WSTR output */
        if (wDstType == 130 /* DBTYPE_WSTR */) {
            std::u16string w;
            HRESULT hr = format_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
            if (hr < 0) { if (hr == (HRESULT)0x80040E57 && pdbsDstStatus) *pdbsDstStatus = 6; return hr; }
            DBLENGTH_ full_bytes = (DBLENGTH_)w.size() * sizeof(WCHAR);
            if (pcbDstLength) *pcbDstLength = full_bytes;
            if (!pDst) { if (pdbsDstStatus) *pdbsDstStatus = 0; return S_OK; }
            if (cbDstMaxLength < sizeof(WCHAR)) {
                if (pdbsDstStatus) *pdbsDstStatus = 6; /* DBSTATUS_E_DATAOVERFLOW */
                return (HRESULT)0x80040E21; /* DB_E_ERRORSOCCURRED */
            }
            size_t cap_chars = (size_t)(cbDstMaxLength / sizeof(WCHAR)) - 1;
            size_t copy_chars = w.size() <= cap_chars ? w.size() : cap_chars;
            if (!tt_mem_writable(pDst, (copy_chars + 1) * sizeof(WCHAR))) return E_INVALIDARG;
            WCHAR *outw = (WCHAR *)pDst;
            if (copy_chars) memcpy(outw, w.data(), copy_chars * sizeof(WCHAR));
            outw[copy_chars] = 0;
            if (pdbsDstStatus) *pdbsDstStatus = (copy_chars < w.size()) ? 4 : 0;
            return S_OK;
        }
        /* DBTYPE_STR output */
        if (wDstType == 129 /* DBTYPE_STR */) {
            std::string a;
            if (wSrcType == 129 /* STR -> STR preserves embedded NULs */) {
                if (!pSrc) return E_INVALIDARG;
                size_t len = 0;
                if ((dwFlags & 2u) /* DBDATACONVERT_LENGTHFROMNTS */ || cbSrcLength == 0) {
                    if (!tt_safe_strnlen((const char *)pSrc, 1, 65536, &len)) return E_INVALIDARG;
                } else {
                    len = cbSrcLength;
                    if (len > (size_t)INT_MAX || !tt_mem_readable(pSrc, len)) return E_INVALIDARG;
                }
                a.assign((const char *)pSrc, len);
            } else {
                std::u16string w;
                HRESULT hr = format_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
                if (hr < 0) { if (hr == (HRESULT)0x80040E57 && pdbsDstStatus) *pdbsDstStatus = 6; return hr; }
                if (!w.empty()) {
                    int alen = tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), nullptr, 0);
                    if (alen < 0) return E_INVALIDARG;
                    a.resize((size_t)alen);
                    if (alen > 0) {
                        int wr = tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), a.data(), alen);
                        if (wr < 0) return E_INVALIDARG;
                        a.resize((size_t)wr);
                    }
                }
            }
            if (pcbDstLength) *pcbDstLength = (DBLENGTH_)a.size();
            if (!pDst) { if (pdbsDstStatus) *pdbsDstStatus = 0; return S_OK; }
            if (cbDstMaxLength < 1) {
                if (pdbsDstStatus) *pdbsDstStatus = 6; /* DBSTATUS_E_DATAOVERFLOW */
                return (HRESULT)0x80040E21; /* DB_E_ERRORSOCCURRED */
            }
            size_t cap = (size_t)cbDstMaxLength - 1;
            size_t copy_n = a.size() <= cap ? a.size() : cap;
            if (!tt_mem_writable(pDst, copy_n + 1)) return E_INVALIDARG;
            char *outa = (char *)pDst;
            if (copy_n) memcpy(outa, a.data(), copy_n);
            outa[copy_n] = 0;
            if (pdbsDstStatus) *pdbsDstStatus = (copy_n < a.size()) ? 4 : 0;
            return S_OK;
        }
        /* DBTYPE_BYTES output */
        if (wDstType == 128 /* DBTYPE_BYTES */) {
            if (wSrcType == 128) {
                if (cbSrcLength && (!pSrc || !tt_mem_readable(pSrc, cbSrcLength))) return E_INVALIDARG;
                if (pcbDstLength) *pcbDstLength = cbSrcLength;
                if (!pDst) { if (pdbsDstStatus) *pdbsDstStatus = 0; return S_OK; }
                DBLENGTH_ copy_n = cbSrcLength <= cbDstMaxLength ? cbSrcLength : cbDstMaxLength;
                if (copy_n) {
                    if (!tt_mem_writable(pDst, copy_n)) return E_INVALIDARG;
                    memmove(pDst, pSrc, copy_n);
                }
                if (pdbsDstStatus) *pdbsDstStatus = (copy_n < cbSrcLength) ? 4 : 0;
                return S_OK;
            }
            DBLENGTH_ fsz = is_ptr_type(wSrcType) ? 0 : fixed_size(wSrcType);
            if (fsz) {
                if (!pSrc || !tt_mem_readable(pSrc, fsz)) return E_INVALIDARG;
                if (pcbDstLength) *pcbDstLength = fsz;
                DBLENGTH_ copy_n = fsz <= cbDstMaxLength ? fsz : cbDstMaxLength;
                if (copy_n) {
                    if (!pDst || !tt_mem_writable(pDst, copy_n)) return E_INVALIDARG;
                    memmove(pDst, pSrc, copy_n);
                }
                if (pdbsDstStatus) *pdbsDstStatus = (copy_n < fsz) ? 4 : 0;
                return S_OK;
            }
            return (HRESULT)0x80040E1D;
        }
        /* DBTYPE_GUID output */
        if (wDstType == 72 /* DBTYPE_GUID */) {
            if (pDst ? !tt_mem_writable(pDst, sizeof(GUID)) : (cbDstMaxLength != 0)) return E_INVALIDARG;
            GUID g{};
            if (wSrcType == 0) {
                /* GUID_NULL */
            } else if (wSrcType == 72) {
                if (!pSrc || !tt_mem_readable(pSrc, sizeof(GUID))) return E_INVALIDARG;
                memcpy(&g, pSrc, sizeof(GUID));
            } else if (wSrcType == 8 || wSrcType == 129 || wSrcType == 130) {
                std::u16string w;
                HRESULT hr = read_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
                if (hr < 0) return hr;
                if (!parse_guid_u16(w, &g)) {
                    if (pcbDstLength) *pcbDstLength = sizeof(GUID);
                    if (pdbsDstStatus) *pdbsDstStatus = 2; /* DBSTATUS_E_CANTCONVERTVALUE */
                    return (HRESULT)0x800401F3; /* CO_E_CLASSSTRING */
                }
            } else {
                return (HRESULT)0x80040E1D;
            }
            if (pDst) memcpy(pDst, &g, sizeof(GUID));
            if (pcbDstLength) *pcbDstLength = sizeof(GUID);
            if (pdbsDstStatus) *pdbsDstStatus = 0;
            return S_OK;
        }
        /* DBTYPE_DBDATE / DBTYPE_DBTIMESTAMP / DBTYPE_DATE output */
        if (wDstType == 133 || wDstType == 135 || wDstType == 7) {
            DBLENGTH_ dsz = fixed_size(wDstType);
            if (pDst ? !tt_mem_writable(pDst, dsz) : (cbDstMaxLength != 0)) return E_INVALIDARG;
            DbTs_ ts{};
            double ole_d = 0.0;
            bool have_ts = false, have_date = false;
            if (wSrcType == 0) {
                ole_d = 0.0; have_date = true;
            } else if (wSrcType == 133) {
                DbDate_ d; if (!pSrc || !tt_mem_readable(pSrc, sizeof(d))) return E_INVALIDARG;
                memcpy(&d, pSrc, sizeof(d));
                ts.year = d.year; ts.month = d.month; ts.day = d.day;
                have_ts = true;
            } else if (wSrcType == 135) {
                if (!pSrc || !tt_mem_readable(pSrc, sizeof(ts))) return E_INVALIDARG;
                memcpy(&ts, pSrc, sizeof(ts));
                have_ts = true;
            } else if (wSrcType == 7 || wSrcType == 5 || wSrcType == 4 || wSrcType == 2 || wSrcType == 3 ||
                       wSrcType == 16 || wSrcType == 17 || wSrcType == 18 || wSrcType == 19 || wSrcType == 20 || wSrcType == 21) {
                NumVal nv;
                HRESULT hr = read_src_num(wSrcType, cbSrcLength, pSrc, dwFlags, &nv);
                if (hr < 0) return hr;
                ole_d = nv.is_signed_int ? (double)nv.si : (nv.is_unsigned_int ? (double)nv.ui : nv.d);
                have_date = true;
            } else if (wSrcType == 8 || wSrcType == 129 || wSrcType == 130) {
                std::u16string w;
                HRESULT hr = read_src_wstr(wSrcType, cbSrcLength, pSrc, dwFlags, &w);
                if (hr < 0) return hr;
                if (!parse_iso_ts(w, &ts, wDstType == 135)) {
                    if (pcbDstLength) *pcbDstLength = dsz;
                    if (pdbsDstStatus) *pdbsDstStatus = 2; /* DBSTATUS_E_CANTCONVERTVALUE */
                    return (HRESULT)0x80020005; /* DISP_E_TYPEMISMATCH */
                }
                have_ts = true;
            } else {
                return (HRESULT)0x80040E1D;
            }
            if (wDstType == 7) {
                double outd = have_date ? ole_d : civil_to_ole_date(ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, ts.fraction);
                if (pDst) memcpy(pDst, &outd, sizeof(outd));
            } else if (wDstType == 133) {
                if (!have_ts) {
                    if (!ole_date_valid(ole_d)) { if (pdbsDstStatus) *pdbsDstStatus = 6; return (HRESULT)0x80040E57; }
                    ole_date_to_ts(ole_d, &ts);
                }
                DbDate_ d = { ts.year, ts.month, ts.day };
                if (pDst) memcpy(pDst, &d, sizeof(d));
            } else {
                if (!have_ts) {
                    if (!ole_date_valid(ole_d)) { if (pdbsDstStatus) *pdbsDstStatus = 6; return (HRESULT)0x80040E57; }
                    ole_date_to_ts(ole_d, &ts);
                }
                if (pDst) memcpy(pDst, &ts, sizeof(ts));
            }
            if (pcbDstLength) *pcbDstLength = dsz;
            if (pdbsDstStatus) *pdbsDstStatus = 0;
            return S_OK;
        }
        /* DBTYPE_NUMERIC output */
        if (wDstType == 131 /* DBTYPE_NUMERIC */)
            return convert_to_numeric(wSrcType, cbSrcLength, pcbDstLength, pSrc, pDst, pdbsDstStatus, bPrecision, bScale, dwFlags);
        /* Same fixed-size type copy (handle COM/SAFEARRAY ownership explicitly) */
        if (wSrcType == wDstType) {
            if (wSrcType == 9 /* DBTYPE_IDISPATCH */ || wSrcType == 13 /* DBTYPE_IUNKNOWN */) {
                if (!pSrc || !tt_mem_readable(pSrc, sizeof(IUnknown *)) ||
                    !pDst || !tt_mem_writable(pDst, sizeof(IUnknown *)))
                    return E_INVALIDARG;
                IUnknown *u = nullptr;
                memcpy(&u, pSrc, sizeof(u));
                if (u) {
                    if (!tt_probe_com_slots(u, {})) return E_INVALIDARG;
                    { tt::AppCall app; u->AddRef(); }
                }
                memcpy(pDst, &u, sizeof(u));
                if (pcbDstLength) *pcbDstLength = sizeof(IUnknown *);
                if (pdbsDstStatus) *pdbsDstStatus = 0;
                return S_OK;
            }
            if (wSrcType & 0x2000 /* DBTYPE_ARRAY */) {
                if (!pSrc || !tt_mem_readable(pSrc, sizeof(SAFEARRAY *)) ||
                    !pDst || !tt_mem_writable(pDst, sizeof(SAFEARRAY *)))
                    return E_INVALIDARG;
                SAFEARRAY *sa = nullptr;
                memcpy(&sa, pSrc, sizeof(sa));
                SAFEARRAY *copy = nullptr;
                if (sa) {
                    if (!tt_mem_readable(sa, sizeof(SAFEARRAY))) return E_INVALIDARG;
                    using fn_copy = HRESULT (WINAPI *)(SAFEARRAY *, SAFEARRAY **);
                    auto sa_copy = lookup_fn<fn_copy>("oleaut32", "SafeArrayCopy");
                    if (!sa_copy) return E_FAIL;
                    HRESULT hr = sa_copy(sa, &copy);
                    if (hr < 0) return hr;
                }
                memcpy(pDst, &copy, sizeof(copy));
                if (pcbDstLength) *pcbDstLength = sizeof(SAFEARRAY *);
                if (pdbsDstStatus) *pdbsDstStatus = 0;
                return S_OK;
            }
            DBLENGTH_ fsz = is_ptr_type(wSrcType) ? 0 : fixed_size(wSrcType);
            if (fsz) {
                if (!pSrc || !tt_mem_readable(pSrc, fsz)) return E_INVALIDARG;
                if (pDst ? !tt_mem_writable(pDst, fsz) : (cbDstMaxLength != 0)) return E_INVALIDARG;
                if (pDst) memmove(pDst, pSrc, fsz);
                if (pcbDstLength) *pcbDstLength = fsz;
                if (pdbsDstStatus) *pdbsDstStatus = 0;
                return S_OK;
            }
        }
        /* Scalar numeric / BOOL / CY conversions */
        if (wDstType == 16 || wDstType == 2 || wDstType == 3 || wDstType == 20 ||
            wDstType == 17 || wDstType == 18 || wDstType == 19 || wDstType == 21 ||
            wDstType == 4 || wDstType == 5 || wDstType == 6 || wDstType == 11) {
            DBLENGTH_ dsz = fixed_size(wDstType);
            if (pDst ? !tt_mem_writable(pDst, dsz) : (cbDstMaxLength != 0)) return E_INVALIDARG;
            uint8_t scratch_dst[16]{};
            void *dst_buf = pDst ? pDst : scratch_dst;
            NumVal nv;
            HRESULT hr = read_src_num(wSrcType, cbSrcLength, pSrc, dwFlags, &nv);
            if (hr < 0) {
                if (hr == (HRESULT)0x80020005 && pdbsDstStatus) *pdbsDstStatus = 2; /* DBSTATUS_E_CANTCONVERTVALUE */
                else if (hr == (HRESULT)0x80040E57 && pdbsDstStatus) *pdbsDstStatus = 6;
                return hr;
            }
            auto fail_overflow = [&]() -> HRESULT {
                if (pdbsDstStatus) *pdbsDstStatus = 6; /* DBSTATUS_E_DATAOVERFLOW */
                if ((wSrcType == 17 && wDstType == 16) ||
                    (wSrcType == 18 && wDstType == 2)  ||
                    (wSrcType == 19 && wDstType == 3))
                    return (HRESULT)0x80040E21; /* DB_E_ERRORSOCCURRED; pcbDstLength untouched */
                if (pcbDstLength) *pcbDstLength = dsz;
                if (wSrcType == 20 || wSrcType == 21) return (HRESULT)0x80040E21;
                return (HRESULT)0x80040E57; /* DB_E_DATAOVERFLOW */
            };
            auto fail_sign = [&]() -> HRESULT {
                if (pdbsDstStatus) *pdbsDstStatus = 5; /* DBSTATUS_E_SIGNMISMATCH */
                return (HRESULT)0x80040E21; /* DB_E_ERRORSOCCURRED */
            };
            if (wDstType == 16 || wDstType == 2 || wDstType == 3 || wDstType == 20) {
                int64_t v = 0; bool ov = false;
                if (!num_to_i64(nv, &v, &ov)) return fail_overflow();
                if (wDstType == 16) { if (v < INT8_MIN || v > INT8_MAX) return fail_overflow(); int8_t o = (int8_t)v; memcpy(dst_buf, &o, 1); }
                else if (wDstType == 2) { if (v < INT16_MIN || v > INT16_MAX) return fail_overflow(); int16_t o = (int16_t)v; memcpy(dst_buf, &o, 2); }
                else if (wDstType == 3) { if (v < INT32_MIN || v > INT32_MAX) return fail_overflow(); int32_t o = (int32_t)v; memcpy(dst_buf, &o, 4); }
                else { memcpy(dst_buf, &v, 8); }
            } else if (wDstType == 17 || wDstType == 18 || wDstType == 19 || wDstType == 21) {
                uint64_t v = 0; bool neg = false, ov = false;
                if (!num_to_u64(nv, &v, &neg, &ov)) return neg ? fail_sign() : fail_overflow();
                if (wDstType == 17) { if (v > UINT8_MAX) return fail_overflow(); uint8_t o = (uint8_t)v; memcpy(dst_buf, &o, 1); }
                else if (wDstType == 18) { if (v > UINT16_MAX) return fail_overflow(); uint16_t o = (uint16_t)v; memcpy(dst_buf, &o, 2); }
                else if (wDstType == 19) { if (v > UINT32_MAX) return fail_overflow(); uint32_t o = (uint32_t)v; memcpy(dst_buf, &o, 4); }
                else { memcpy(dst_buf, &v, 8); }
            } else if (wDstType == 4) {
                double dv = nv.is_signed_int ? (double)nv.si : (nv.is_unsigned_int ? (double)nv.ui : nv.d);
                float o = (float)dv;
                if (!std::isfinite(o) && std::isfinite(dv)) return fail_overflow();
                memcpy(dst_buf, &o, 4);
            } else if (wDstType == 5) {
                double dv = nv.is_signed_int ? (double)nv.si : (nv.is_unsigned_int ? (double)nv.ui : nv.d);
                memcpy(dst_buf, &dv, 8);
            } else if (wDstType == 6) {
                double dv = nv.is_signed_int ? (double)nv.si : (nv.is_unsigned_int ? (double)nv.ui : nv.d);
                double sc = nearbyint(dv * 10000.0);
                if (!std::isfinite(sc) || sc < -9223372036854775808.0 || sc >= 9223372036854775808.0) return fail_overflow();
                int64_t o = (int64_t)sc;
                memcpy(dst_buf, &o, 8);
            } else { /* DBTYPE_BOOL */
                bool nz = nv.is_signed_int ? (nv.si != 0) : (nv.is_unsigned_int ? (nv.ui != 0) : (nv.d != 0.0));
                int16_t o = nz ? (int16_t)-1 : (int16_t)0;
                memcpy(dst_buf, &o, 2);
            }
            if (pcbDstLength) *pcbDstLength = dsz;
            if (pdbsDstStatus) *pdbsDstStatus = 0;
            return S_OK;
        }
        return (HRESULT)0x80040E1D; /* DB_E_UNSUPPORTEDCONVERSION */
    }
    HRESULT WINAPI CanConvert(DBTYPE_ wSrcType, DBTYPE_ wDstType) override
    {
        return can_convert_types(wSrcType, wDstType) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetConversionSize(DBTYPE_ wSrcType, DBTYPE_ wDstType, DBLENGTH_ *pcbSrcLength,
                                     DBLENGTH_ *pcbDstLength, void *pSrc) override
    {
        if (!pcbDstLength || !tt_mem_writable(pcbDstLength, sizeof(DBLENGTH_))) return E_INVALIDARG;
        if (!can_convert_types(wSrcType, wDstType)) return (HRESULT)0x80040E1D;
        DBLENGTH_ fsz = fixed_size(wDstType);
        if (fsz) { *pcbDstLength = fsz; return S_OK; }
        if (wSrcType & 0x4000) {
            if (pSrc) {
                if (!tt_mem_readable(pSrc, sizeof(void *))) return E_INVALIDARG;
                void *deref = nullptr;
                memcpy(&deref, pSrc, sizeof(void *));
                pSrc = deref;
            }
            wSrcType &= ~0x4000;
        }
        DBTYPE_ sb = wSrcType & 0x0FFFu;
        bool has_slen = pcbSrcLength && tt_mem_readable(pcbSrcLength, sizeof(DBLENGTH_));
        DBLENGTH_ slen = has_slen ? *pcbSrcLength : 0;
        if (sb == 12 /* VARIANT */ && pSrc && tt_mem_readable(pSrc, sizeof(VARIANT))) {
            VARIANT v; memcpy(&v, pSrc, sizeof(VARIANT));
            if (v.vt == VT_BSTR && v.bstrVal && (uintptr_t)v.bstrVal >= sizeof(UINT) &&
                tt_mem_readable((const BYTE *)v.bstrVal - sizeof(UINT), sizeof(UINT))) {
                UINT blen = tt_SysStringLen(v.bstrVal);
                size_t c1 = 0, bytes = 0;
                if (wDstType == 130) {
                    if (!tt::checked_add((size_t)blen, (size_t)1, &c1) ||
                        !tt::checked_mul(c1, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
                    *pcbDstLength = (DBLENGTH_)bytes;
                    return S_OK;
                }
                if (wDstType == 129) {
                    if (!tt::checked_add((size_t)blen, (size_t)1, &c1)) return E_INVALIDARG;
                    *pcbDstLength = (DBLENGTH_)c1;
                    return S_OK;
                }
                if (wDstType == 128) { *pcbDstLength = (DBLENGTH_)(blen / 2); return S_OK; }
            }
            if (v.vt == (VT_ARRAY | VT_UI1) && wDstType == 128 && v.parray &&
                tt_mem_readable(v.parray, sizeof(SAFEARRAY))) {
                using fn_bound = HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *);
                auto get_lb = lookup_fn<fn_bound>("oleaut32", "SafeArrayGetLBound");
                auto get_ub = lookup_fn<fn_bound>("oleaut32", "SafeArrayGetUBound");
                LONG lb = 0, ub = -1;
                if (get_lb && get_ub && get_lb(v.parray, 1, &lb) >= 0 && get_ub(v.parray, 1, &ub) >= 0) {
                    int64_t diff = (ub >= lb) ? ((int64_t)ub - (int64_t)lb + 1) : 0;
                    if (diff < 0 || (uint64_t)diff > (uint64_t)SIZE_MAX) return E_INVALIDARG;
                    *pcbDstLength = (DBLENGTH_)diff;
                    return S_OK;
                }
            }
            *pcbDstLength = 110;
            return S_OK;
        }
        if (sb == 130 /* WSTR */) {
            size_t chars = 0, c1 = 0, bytes = 0;
            if (has_slen) chars = (size_t)(slen / sizeof(WCHAR));
            else if (pSrc && tt_safe_strnlen((const WCHAR *)pSrc, 2, 65536, &chars)) {}
            else { *pcbDstLength = 110; return S_OK; }
            if (wDstType == 130) {
                if (!tt::checked_add(chars, (size_t)1, &c1) ||
                    !tt::checked_mul(c1, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
                *pcbDstLength = (DBLENGTH_)bytes;
            } else if (wDstType == 129) {
                if (!tt::checked_add(chars, (size_t)1, &c1)) return E_INVALIDARG;
                *pcbDstLength = (DBLENGTH_)c1;
            } else {
                *pcbDstLength = (DBLENGTH_)(chars / 2);
            }
            return S_OK;
        }
        if (sb == 129 /* STR */) {
            size_t chars = 0, c1 = 0, bytes = 0;
            if (has_slen) chars = (size_t)slen;
            else if (pSrc && tt_safe_strnlen((const char *)pSrc, 1, 65536, &chars)) {}
            else { *pcbDstLength = 110; return S_OK; }
            if (wDstType == 130) {
                if (!tt::checked_add(chars, (size_t)1, &c1) ||
                    !tt::checked_mul(c1, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
                *pcbDstLength = (DBLENGTH_)bytes;
            } else if (wDstType == 129) {
                if (!tt::checked_add(chars, (size_t)1, &c1)) return E_INVALIDARG;
                *pcbDstLength = (DBLENGTH_)c1;
            } else {
                *pcbDstLength = (DBLENGTH_)(chars / 2);
            }
            return S_OK;
        }
        if (sb == 128 /* BYTES */ && has_slen) {
            if (wDstType == 128) { *pcbDstLength = slen; return S_OK; }
            if (slen > (DBLENGTH_)(SIZE_MAX / 4 - 1)) return E_INVALIDARG;
            *pcbDstLength = (wDstType == 130) ? (slen * 2 + 1) * sizeof(WCHAR) : slen * 2 + 1;
            return S_OK;
        }
        *pcbDstLength = 110;
        return S_OK;
    }
};

class ExtendedErrorInfoObj final : public tt::Com<ExtendedErrorInfoObj, IErrorRecords_> {
    struct Rec {
        OLEDB_ERRORINFO_ info;
        DWORD lookup_id;
        DWORD dyn_id;
        ComBox<IUnknown> custom;
        std::vector<VarBox> args;
        std::vector<DISPID> named_args;
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Rec> recs_;

    class ErrInfoTearOff final : public IErrorInfo_ {
        ExtendedErrorInfoObj *p_;
    public:
        explicit ErrInfoTearOff(ExtendedErrorInfoObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetGUID(GUID *g) override { return p_->get_record_guid(0, g); }
        HRESULT WINAPI GetSource(BSTR *s) override { return p_->get_record_source(0, s); }
        HRESULT WINAPI GetDescription(BSTR *s) override { return p_->get_record_description(0, s); }
        HRESULT WINAPI GetHelpFile(BSTR *s) override { return p_->get_record_help_file(0, s); }
        HRESULT WINAPI GetHelpContext(DWORD *c) override { return p_->get_record_help_context(0, c); }
    };

    class RecordErrInfoObj final : public tt::Com<RecordErrInfoObj, IErrorInfo_> {
        ComBox<ExtendedErrorInfoObj> owner_;
        ULONG rec_num_;
    public:
        RecordErrInfoObj(ExtendedErrorInfoObj *o, ULONG rec_num) : rec_num_(rec_num)
        {
            if (o) { o->AddRef(); owner_ = adopt_com(o); }
        }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            HRESULT hr = S_OK;
            const GUID *riid = tt_refiid_ptr(iid);
            if (!probe_qi_args(riid, out, &hr)) return hr;
            if (*riid == IID_IUnknown || *riid == IID_IErrorInfo_) {
                AddRef(); *out = static_cast<IErrorInfo_ *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        HRESULT WINAPI GetGUID(GUID *g) override
        {
            return (owner_ && owner_->ptr) ? owner_->ptr->get_record_guid(rec_num_, g) : E_FAIL;
        }
        HRESULT WINAPI GetSource(BSTR *s) override
        {
            return (owner_ && owner_->ptr) ? owner_->ptr->get_record_source(rec_num_, s) : E_FAIL;
        }
        HRESULT WINAPI GetDescription(BSTR *s) override
        {
            return (owner_ && owner_->ptr) ? owner_->ptr->get_record_description(rec_num_, s) : E_FAIL;
        }
        HRESULT WINAPI GetHelpFile(BSTR *s) override
        {
            return (owner_ && owner_->ptr) ? owner_->ptr->get_record_help_file(rec_num_, s) : E_FAIL;
        }
        HRESULT WINAPI GetHelpContext(DWORD *c) override
        {
            return (owner_ && owner_->ptr) ? owner_->ptr->get_record_help_context(rec_num_, c) : E_FAIL;
        }
    };

    ErrInfoTearOff errinfo_{ this };
public:
    ~ExtendedErrorInfoObj() { pthread_mutex_destroy(&mu_); }

    HRESULT get_record_guid(ULONG ulRecordNum, GUID *g)
    {
        if (!g) return E_INVALIDARG;
        if (!tt_mem_writable(g, sizeof(GUID))) return E_POINTER;
        GUID res{};
        pthread_mutex_lock(&mu_);
        if (ulRecordNum < recs_.size()) res = recs_[recs_.size() - 1 - ulRecordNum].info.iid;
        pthread_mutex_unlock(&mu_);
        *g = res;
        return S_OK;
    }
    HRESULT get_record_source(ULONG, BSTR *s)
    {
        if (!s) return E_INVALIDARG;
        if (!tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        *s = nullptr;
        return E_FAIL;
    }
    HRESULT get_record_description(ULONG ulRecordNum, BSTR *s)
    {
        if (!s) return E_INVALIDARG;
        if (!tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool has = (ulRecordNum < recs_.size());
        pthread_mutex_unlock(&mu_);
        if (!has) { *s = nullptr; return E_FAIL; }
        return copy_bstr_out(u"OLE DB Error", s);
    }
    HRESULT get_record_help_file(ULONG, BSTR *s)
    {
        if (!s) return E_INVALIDARG;
        if (!tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        *s = nullptr;
        return E_FAIL;
    }
    HRESULT get_record_help_context(ULONG, DWORD *c)
    {
        if (!c) return E_INVALIDARG;
        if (!tt_mem_writable(c, sizeof(DWORD))) return E_POINTER;
        *c = 0;
        return E_FAIL;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IErrorRecords_) {
            AddRef(); *out = static_cast<IErrorRecords_ *>(this); return S_OK;
        }
        if (*riid == IID_IErrorInfo_) {
            AddRef(); *out = static_cast<IErrorInfo_ *>(&errinfo_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI AddErrorRecord(OLEDB_ERRORINFO_ *pErrorInfo, DWORD dwLookupID, DISPPARAMS *pdispparams,
                                  IUnknown *punkCustomError, DWORD dwDynamicErrorID) override
    {
        if (!pErrorInfo || !tt_mem_readable(pErrorInfo, sizeof(OLEDB_ERRORINFO_))) return E_INVALIDARG;
        if (punkCustomError && !tt_probe_com_slots(punkCustomError, {})) return E_INVALIDARG;
        auto *copied_args = new (std::nothrow) std::vector<VarBox>();
        if (!copied_args) return E_OUTOFMEMORY;
        tt::UnwindUndo args_undo(copied_args, [](void *p) { delete static_cast<std::vector<VarBox> *>(p); });
        std::vector<DISPID> copied_named;
        if (pdispparams) {
            if (!tt_mem_readable(pdispparams, sizeof(DISPPARAMS))) { args_undo.end(); delete copied_args; return E_INVALIDARG; }
            DISPPARAMS dp;
            memcpy(&dp, pdispparams, sizeof dp);
            if (dp.cArgs > 65536 || dp.cNamedArgs > 65536) { args_undo.end(); delete copied_args; return E_INVALIDARG; }
            if (dp.cArgs > 0) {
                if (!dp.rgvarg || !tt_mem_readable(dp.rgvarg, (size_t)dp.cArgs * sizeof(VARIANT))) {
                    args_undo.end(); delete copied_args; return E_INVALIDARG;
                }
                copied_args->reserve(dp.cArgs);
                for (UINT i = 0; i < dp.cArgs; i++) {
                    VARIANT cp;
                    HRESULT hr = safe_copy_variant_ind(&dp.rgvarg[i], &cp);
                    if (hr < 0) { args_undo.end(); delete copied_args; return hr; }
                    VarBox vb = adopt_var(cp);
                    if (!vb) { args_undo.end(); delete copied_args; return E_OUTOFMEMORY; }
                    copied_args->push_back(std::move(vb));
                }
            }
            if (dp.cNamedArgs > 0) {
                if (!dp.rgdispidNamedArgs ||
                    !tt_mem_readable(dp.rgdispidNamedArgs, (size_t)dp.cNamedArgs * sizeof(DISPID))) {
                    args_undo.end(); delete copied_args; return E_INVALIDARG;
                }
                copied_named.assign(dp.rgdispidNamedArgs, dp.rgdispidNamedArgs + dp.cNamedArgs);
            }
        }
        if (punkCustomError) { tt::AppCall app; punkCustomError->AddRef(); }
        ComBox<IUnknown> cust = adopt_com(punkCustomError);
        if (punkCustomError && !cust) { args_undo.end(); delete copied_args; return E_OUTOFMEMORY; }
        Rec r;
        r.info = *pErrorInfo;
        r.lookup_id = dwLookupID;
        r.dyn_id = dwDynamicErrorID;
        r.custom = std::move(cust);
        r.args = std::move(*copied_args);
        args_undo.end();
        delete copied_args;
        r.named_args = std::move(copied_named);
        pthread_mutex_lock(&mu_);
        recs_.push_back(std::move(r));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetBasicErrorInfo(ULONG ulRecordNum, OLEDB_ERRORINFO_ *pErrorInfo) override
    {
        if (!pErrorInfo || !tt_mem_writable(pErrorInfo, sizeof(OLEDB_ERRORINFO_))) return E_INVALIDARG;
        OLEDB_ERRORINFO_ info{};
        pthread_mutex_lock(&mu_);
        if (ulRecordNum >= recs_.size()) { pthread_mutex_unlock(&mu_); return DB_E_BADRECORDNUM_; }
        info = recs_[recs_.size() - 1 - ulRecordNum].info;
        pthread_mutex_unlock(&mu_);
        *pErrorInfo = info;
        return S_OK;
    }
    HRESULT WINAPI GetCustomErrorObject(ULONG ulRecordNum, const GUID &riid, IUnknown **ppObject) override
    {
        if (!ppObject || !tt_mem_writable(ppObject, sizeof(IUnknown *))) return E_INVALIDARG;
        *ppObject = nullptr;
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        ComBox<IUnknown> custom;
        pthread_mutex_lock(&mu_);
        if (ulRecordNum >= recs_.size()) { pthread_mutex_unlock(&mu_); return DB_E_BADRECORDNUM_; }
        custom = recs_[recs_.size() - 1 - ulRecordNum].custom;
        pthread_mutex_unlock(&mu_);
        if (!custom || !custom->ptr) return S_OK;
        if (!tt_probe_com_slots(custom->ptr, {})) return E_FAIL;
        tt::AppCall app;
        return custom->ptr->QueryInterface(riid, reinterpret_cast<void **>(ppObject));
    }
    HRESULT WINAPI GetErrorInfo(ULONG ulRecordNum, LCID, IErrorInfo_ **ppErrorInfo) override
    {
        if (!ppErrorInfo || !tt_mem_writable(ppErrorInfo, sizeof(IErrorInfo_ *))) return E_INVALIDARG;
        *ppErrorInfo = nullptr;
        pthread_mutex_lock(&mu_);
        bool bad = (ulRecordNum >= recs_.size());
        pthread_mutex_unlock(&mu_);
        if (bad) return DB_E_BADRECORDNUM_;
        if (ulRecordNum == 0) {
            AddRef();
            *ppErrorInfo = static_cast<IErrorInfo_ *>(&errinfo_);
            return S_OK;
        }
        auto *ei = new (std::nothrow) RecordErrInfoObj(this, ulRecordNum);
        if (!ei) return E_OUTOFMEMORY;
        *ppErrorInfo = ei;
        return S_OK;
    }
    HRESULT WINAPI GetErrorParameters(ULONG ulRecordNum, DISPPARAMS *pdispparams) override
    {
        if (!pdispparams || !tt_mem_writable(pdispparams, sizeof(DISPPARAMS))) return E_INVALIDARG;
        std::vector<VarBox> args;
        std::vector<DISPID> named;
        pthread_mutex_lock(&mu_);
        if (ulRecordNum >= recs_.size()) { pthread_mutex_unlock(&mu_); return DB_E_BADRECORDNUM_; }
        const Rec &rec = recs_[recs_.size() - 1 - ulRecordNum];
        args = rec.args;
        named = rec.named_args;
        pthread_mutex_unlock(&mu_);

        memset(pdispparams, 0, sizeof(DISPPARAMS));
        VARIANT *rg = nullptr;
        DISPID *nm = nullptr;
        if (!args.empty()) {
            size_t rg_sz = args.size() * sizeof(VARIANT);
            rg = (VARIANT *)tt_CoTaskMemAlloc(rg_sz);
            if (!rg) return E_OUTOFMEMORY;
            memset(rg, 0, rg_sz);
            for (size_t i = 0; i < args.size(); i++) {
                tt_VariantInit(&rg[i]);
                if (args[i]) {
                    HRESULT hr = tt_VariantCopy(&rg[i], &args[i]->v);
                    if (hr < 0) {
                        for (size_t j = 0; j < i; j++) tt_VariantClear(&rg[j]);
                        tt_CoTaskMemFree(rg);
                        return hr;
                    }
                }
            }
        }
        if (!named.empty()) {
            nm = (DISPID *)tt_CoTaskMemAlloc(named.size() * sizeof(DISPID));
            if (!nm) {
                if (rg) {
                    for (size_t i = 0; i < args.size(); i++) tt_VariantClear(&rg[i]);
                    tt_CoTaskMemFree(rg);
                }
                return E_OUTOFMEMORY;
            }
            memcpy(nm, named.data(), named.size() * sizeof(DISPID));
        }
        pdispparams->rgvarg = rg;
        pdispparams->cArgs = (UINT)args.size();
        pdispparams->rgdispidNamedArgs = nm;
        pdispparams->cNamedArgs = (UINT)named.size();
        return S_OK;
    }
    HRESULT WINAPI GetRecordCount(ULONG *records) override
    {
        if (!records || !tt_mem_writable(records, sizeof(ULONG))) return E_INVALIDARG;
        ULONG n = 0; { tt::ScopedLock l(mu_); n = (ULONG)recs_.size(); } *records = n;
        return S_OK;
    }
};

class RowPositionObj final : public tt::Com<RowPositionObj, IRowPosition_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<IUnknown> rowset_;
    HCHAPTER_ chapter_ = 0;
    HROW_ row_ = 0;
    DWORD flags_ = 1; /* DBPOSITION_NOROW */
    SingleCPCTearOff<RowPositionObj> cpc_{ this, IID_IRowPositionChange_ };
public:
    ~RowPositionObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IRowPosition_) {
            AddRef(); *out = static_cast<IRowPosition_ *>(this); return S_OK;
        }
        if (*riid == IID_IConnectionPointContainer_) {
            AddRef(); *out = static_cast<IConnectionPointContainer_ *>(&cpc_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IRowPosition_ *>(this), *riid, out);
    }
    HRESULT WINAPI ClearRowPosition() override
    {
        pthread_mutex_lock(&mu_);
        bool has_rs = (rowset_ && rowset_->ptr);
        chapter_ = 0; row_ = 0; flags_ = 1;
        pthread_mutex_unlock(&mu_);
        return has_rs ? S_OK : E_UNEXPECTED_;
    }
    HRESULT WINAPI GetRowPosition(HCHAPTER_ *ch, HROW_ *row, DWORD *fl) override
    {
        if (!ch || !tt_mem_writable(ch, sizeof(HCHAPTER_)) ||
            !row || !tt_mem_writable(row, sizeof(HROW_)) ||
            !fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        bool has_rs = (rowset_ && rowset_->ptr);
        HCHAPTER_ c = has_rs ? chapter_ : 0;
        HROW_ r = has_rs ? row_ : 0;
        DWORD f = has_rs ? flags_ : 1;
        pthread_mutex_unlock(&mu_);
        *ch = c;
        *row = r;
        *fl = f;
        return has_rs ? S_OK : E_UNEXPECTED_;
    }
    HRESULT WINAPI GetRowset(const GUID &riid, IUnknown **rowset) override
    {
        if (!rowset || !tt_mem_writable(rowset, sizeof(IUnknown *))) return E_INVALIDARG;
        *rowset = nullptr;
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); ComBox<IUnknown> b = rowset_; pthread_mutex_unlock(&mu_);
        if (!b || !b->ptr) return E_UNEXPECTED_;
        if (!tt_probe_com_slots(b->ptr, {})) return E_FAIL;
        tt::AppCall app;
        return b->ptr->QueryInterface(riid, reinterpret_cast<void **>(rowset));
    }
    HRESULT WINAPI Initialize(IUnknown *rowset) override
    {
        if (!rowset || !tt_probe_com_slots(rowset, {})) return E_INVALIDARG;
        { tt::AppCall app; rowset->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(rowset), old;
        pthread_mutex_lock(&mu_);
        old = std::move(rowset_);
        rowset_ = std::move(nb);
        chapter_ = 0; row_ = 0; flags_ = 1;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetRowPosition(HCHAPTER_ ch, HROW_ row, DWORD fl) override
    {
        pthread_mutex_lock(&mu_);
        bool has_rs = (rowset_ && rowset_->ptr);
        if (has_rs) { chapter_ = ch; row_ = row; flags_ = fl; }
        pthread_mutex_unlock(&mu_);
        return has_rs ? S_OK : E_UNEXPECTED_;
    }
};

class MsdasqlObj final : public tt::Com<MsdasqlObj, IDBInitialize_> {
    static constexpr ULONG kDbInitCount = (ULONG)(sizeof(kOleDbInitProps_) / sizeof(kOleDbInitProps_[0]));
    static const OleDbInitPropDef_ *dbinit_table() { return kOleDbInitProps_; }
    static void init_default_prop_value(DWORD id, VARIANT *v)
    {
        tt_VariantInit(v);
        if (id == 0x0040 /* DBPROP_INIT_PROMPT */) {
            v->vt = VT_I2; v->iVal = 4;
        } else if (id == 0x00BA /* DBPROP_INIT_LCID */) {
            typedef LCID (WINAPI *lcid_t)(void);
            static void *slot_;
            auto fn = (lcid_t)tt_cached_builtin(&slot_, "kernel32", "GetUserDefaultLCID");
            v->vt = VT_I4; v->lVal = fn ? (LONG)fn() : 0x0409;
        } else if (id == 0x00F8 /* DBPROP_INIT_OLEDBSERVICES */) {
            v->vt = VT_I4; v->lVal = -1;
        }
    }

    bool initialized_ = false;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    VarBox prop_vals_[kDbInitCount];

    class PropsTearOff final : public IDBProperties_ {
        MsdasqlObj *p_;
        static int find_prop_idx(DWORD id)
        {
            const OleDbInitPropDef_ *tbl = dbinit_table();
            for (ULONG i = 0; i < kDbInitCount; i++) if (tbl[i].id == id) return (int)i;
            return -1;
        }
        HRESULT fill_prop_value(int idx, VARIANT *out)
        {
            const OleDbInitPropDef_ *tbl = dbinit_table();
            pthread_mutex_lock(&p_->mu_);
            VarBox b = p_->prop_vals_[idx];
            pthread_mutex_unlock(&p_->mu_);
            if (b) {
                tt_VariantInit(out);
                return tt_VariantCopy(out, &b->v);
            }
            init_default_prop_value(tbl[idx].id, out);
            return S_OK;
        }
    public:
        explicit PropsTearOff(MsdasqlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetProperties(ULONG cPropIDSets, const void *rgPropIDSets, ULONG *pc, void **prg) override
        {
            if (!pc || !prg) return E_INVALIDARG;
            if (!tt_mem_writable(pc, sizeof(ULONG)) || !tt_mem_writable(prg, sizeof(void *))) return E_POINTER;
            *pc = 0;
            *prg = nullptr;
            const OleDbInitPropDef_ *tbl = dbinit_table();

            if (cPropIDSets == 0) {
                DBPROPSET_ *set = (DBPROPSET_ *)tt_CoTaskMemAlloc(sizeof(DBPROPSET_));
                size_t props_sz = sizeof(DBPROP_) * kDbInitCount;
                DBPROP_ *props = (DBPROP_ *)tt_CoTaskMemAlloc(props_sz);
                if (!set || !props) {
                    if (set) tt_CoTaskMemFree(set);
                    if (props) tt_CoTaskMemFree(props);
                    return E_OUTOFMEMORY;
                }
                memset(set, 0, sizeof(DBPROPSET_));
                memset(props, 0, props_sz);
                for (ULONG i = 0; i < kDbInitCount; i++) {
                    props[i].dwPropertyID = tbl[i].id;
                    props[i].dwOptions = 0;
                    props[i].dwStatus = 0;
                    fill_prop_value((int)i, &props[i].vValue);
                }
                set->rgProperties = props;
                set->cProperties = kDbInitCount;
                set->guidPropertySet = DBPROPSET_DBINIT_;
                *pc = 1;
                *prg = set;
                return S_OK;
            }

            if (!rgPropIDSets || cPropIDSets > 1024 ||
                !tt_mem_readable(rgPropIDSets, cPropIDSets * sizeof(DBPROPIDSET_)))
                return E_INVALIDARG;
            const DBPROPIDSET_ *in_sets = (const DBPROPIDSET_ *)rgPropIDSets;
            size_t out_sets_sz = sizeof(DBPROPSET_) * cPropIDSets;
            DBPROPSET_ *out_sets = (DBPROPSET_ *)tt_CoTaskMemAlloc(out_sets_sz);
            if (!out_sets) return E_OUTOFMEMORY;
            memset(out_sets, 0, out_sets_sz);

            auto free_all = [&](ULONG up_to) {
                for (ULONG k = 0; k < up_to; k++) {
                    if (out_sets[k].rgProperties) {
                        for (ULONG j = 0; j < out_sets[k].cProperties; j++)
                            tt_VariantClear(&out_sets[k].rgProperties[j].vValue);
                        tt_CoTaskMemFree(out_sets[k].rgProperties);
                    }
                }
                tt_CoTaskMemFree(out_sets);
            };

            bool any_ok = false, any_err = false;
            for (ULONG s = 0; s < cPropIDSets; s++) {
                DBPROPIDSET_ in{};
                memcpy(&in, &in_sets[s], sizeof(in));
                out_sets[s].guidPropertySet = in.guidPropertySet;
                bool is_dbinit = (in.guidPropertySet == DBPROPSET_DBINIT_);
                if (in.cPropertyIDs == 0) {
                    if (is_dbinit) {
                        size_t props_sz = sizeof(DBPROP_) * kDbInitCount;
                        DBPROP_ *props = (DBPROP_ *)tt_CoTaskMemAlloc(props_sz);
                        if (!props) { free_all(s); return E_OUTOFMEMORY; }
                        memset(props, 0, props_sz);
                        for (ULONG i = 0; i < kDbInitCount; i++) {
                            props[i].dwPropertyID = tbl[i].id;
                            props[i].dwStatus = 0;
                            fill_prop_value((int)i, &props[i].vValue);
                        }
                        out_sets[s].rgProperties = props;
                        out_sets[s].cProperties = kDbInitCount;
                        any_ok = true;
                    } else {
                        out_sets[s].rgProperties = nullptr;
                        out_sets[s].cProperties = 0;
                    }
                    continue;
                }
                if (!in.rgPropertyIDs || in.cPropertyIDs > 4096 ||
                    !tt_mem_readable(in.rgPropertyIDs, in.cPropertyIDs * sizeof(DWORD))) {
                    free_all(s);
                    return E_INVALIDARG;
                }
                size_t props_sz = sizeof(DBPROP_) * in.cPropertyIDs;
                DBPROP_ *props = (DBPROP_ *)tt_CoTaskMemAlloc(props_sz);
                if (!props) { free_all(s); return E_OUTOFMEMORY; }
                memset(props, 0, props_sz);
                out_sets[s].rgProperties = props;
                out_sets[s].cProperties = in.cPropertyIDs;
                for (ULONG i = 0; i < in.cPropertyIDs; i++) {
                    DWORD pid = in.rgPropertyIDs[i];
                    props[i].dwPropertyID = pid;
                    tt_VariantInit(&props[i].vValue);
                    int idx = is_dbinit ? find_prop_idx(pid) : -1;
                    if (idx >= 0) {
                        props[i].dwStatus = 0;
                        fill_prop_value(idx, &props[i].vValue);
                        any_ok = true;
                    } else {
                        props[i].dwStatus = 1 /* DBPROPSTATUS_NOTSUPPORTED */;
                        any_err = true;
                    }
                }
            }
            *pc = cPropIDSets;
            *prg = out_sets;
            if (!any_err) return S_OK;
            return any_ok ? DB_S_ERRORSOCCURRED_ : DB_E_ERRORSOCCURRED_;
        }
        HRESULT WINAPI GetPropertyInfo(ULONG cPropIDSets, const void *rgPropIDSets, ULONG *pc, void **prg, WCHAR **desc) override
        {
            (void)cPropIDSets; (void)rgPropIDSets;
            if (!pc || !prg) return E_INVALIDARG;
            if (!tt_mem_writable(pc, sizeof(ULONG)) || !tt_mem_writable(prg, sizeof(void *))) return E_POINTER;
            if (desc && !tt_mem_writable(desc, sizeof(WCHAR *))) return E_POINTER;
            *pc = 0;
            *prg = nullptr;
            if (desc) *desc = nullptr;

            const OleDbInitPropDef_ *kProps = dbinit_table();
            size_t infos_sz = sizeof(DBPROPINFO_) * kDbInitCount;
            DBPROPINFOSET_ *set = (DBPROPINFOSET_ *)tt_CoTaskMemAlloc(sizeof(DBPROPINFOSET_));
            DBPROPINFO_ *infos = (DBPROPINFO_ *)tt_CoTaskMemAlloc(infos_sz);
            WCHAR *desc_buf = nullptr;
            size_t desc_sz = 0;
            if (desc) {
                size_t total_chars = 0;
                for (ULONG i = 0; i < kDbInitCount; i++) total_chars += std::char_traits<char16_t>::length(kProps[i].name) + 1;
                desc_sz = total_chars * sizeof(WCHAR);
                desc_buf = (WCHAR *)tt_CoTaskMemAlloc(desc_sz);
            }
            if (!set || !infos || (desc && !desc_buf)) {
                if (set) tt_CoTaskMemFree(set);
                if (infos) tt_CoTaskMemFree(infos);
                if (desc_buf) tt_CoTaskMemFree(desc_buf);
                return E_OUTOFMEMORY;
            }
            memset(set, 0, sizeof(DBPROPINFOSET_));
            memset(infos, 0, infos_sz);
            if (desc_buf) memset(desc_buf, 0, desc_sz);
            WCHAR *cur = desc_buf;
            for (ULONG i = 0; i < kDbInitCount; i++) {
                infos[i].dwPropertyID = kProps[i].id;
                infos[i].dwFlags = 0x0610; /* DBPROPFLAGS_DBINIT | DBPROPFLAGS_READ | DBPROPFLAGS_WRITE */
                infos[i].vtType = kProps[i].vt;
                tt_VariantInit(&infos[i].vValues);
                if (cur) {
                    size_t n = std::char_traits<char16_t>::length(kProps[i].name);
                    memcpy(cur, kProps[i].name, (n + 1) * sizeof(WCHAR));
                    infos[i].pwszDescription = cur;
                    cur += n + 1;
                }
            }
            set->rgPropertyInfos = infos;
            set->cPropertyInfos = kDbInitCount;
            set->guidPropertySet = DBPROPSET_DBINIT_;
            *pc = 1;
            *prg = set;
            if (desc) *desc = desc_buf;
            return S_OK;
        }
        HRESULT WINAPI SetProperties(ULONG cPropSets, void *rgPropSets) override
        {
            if (cPropSets == 0) return S_OK;
            if (!rgPropSets || cPropSets > 1024 || !tt_mem_readable(rgPropSets, cPropSets * sizeof(DBPROPSET_)))
                return E_INVALIDARG;
            DBPROPSET_ *sets = (DBPROPSET_ *)rgPropSets;
            for (ULONG s = 0; s < cPropSets; s++) {
                DBPROPSET_ ps{};
                memcpy(&ps, &sets[s], sizeof(ps));
                if (ps.cProperties == 0) continue;
                if (!ps.rgProperties || ps.cProperties > 4096 ||
                    !tt_mem_writable(ps.rgProperties, ps.cProperties * sizeof(DBPROP_)))
                    return E_INVALIDARG;
                if (!(ps.guidPropertySet == DBPROPSET_DBINIT_)) continue;
                for (ULONG i = 0; i < ps.cProperties; i++) {
                    DWORD pid = ps.rgProperties[i].dwPropertyID;
                    int idx = find_prop_idx(pid);
                    if (idx < 0) { ps.rgProperties[i].dwStatus = 1; continue; }
                    VARIANT cp;
                    if (safe_copy_variant_ind(&ps.rgProperties[i].vValue, &cp) >= 0) {
                        VarBox nb = adopt_var(cp), old;
                        if (!nb) return E_OUTOFMEMORY;
                        pthread_mutex_lock(&p_->mu_);
                        old = std::move(p_->prop_vals_[idx]);
                        p_->prop_vals_[idx] = std::move(nb);
                        pthread_mutex_unlock(&p_->mu_);
                        ps.rgProperties[i].dwStatus = 0;
                    }
                }
            }
            return S_OK;
        }
    };

    class PersistTearOff final : public tt::IUnknown {
        MsdasqlObj *p_;
    public:
        explicit PersistTearOff(MsdasqlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        virtual HRESULT WINAPI GetClassID(GUID *pclsid)
        {
            if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID))) return E_POINTER;
            *pclsid = CLSID_MSDASQL_;
            return S_OK;
        }
        virtual HRESULT WINAPI IsDirty() { return S_FALSE; }
        virtual HRESULT WINAPI Load(const WCHAR *, DWORD) { return S_OK; }
        virtual HRESULT WINAPI Save(const WCHAR *, BOOL) { return S_OK; }
        virtual HRESULT WINAPI SaveCompleted(const WCHAR *) { return S_OK; }
        virtual HRESULT WINAPI GetCurFile(WCHAR **pp)
        {
            if (!pp || !tt_mem_writable(pp, sizeof(WCHAR *))) return E_POINTER;
            *pp = nullptr;
            return S_FALSE;
        }
    };

    PropsTearOff props_{ this };
    PersistTearOff persist_{ this };
public:
    ~MsdasqlObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_IPersist = { 0x0000010c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        static const GUID kIID_IPersistFile = { 0x0000010b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDBInitialize_) {
            AddRef(); *out = static_cast<IDBInitialize_ *>(this); return S_OK;
        }
        if (*riid == IID_IDBProperties_) {
            AddRef(); *out = static_cast<IDBProperties_ *>(&props_); return S_OK;
        }
        if (*riid == kIID_IPersist || *riid == kIID_IPersistFile) {
            AddRef(); *out = static_cast<PersistTearOff *>(&persist_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize() override { __atomic_store_n(&initialized_, true, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI Uninitialize() override { __atomic_store_n(&initialized_, false, __ATOMIC_RELEASE); return S_OK; }
};

class SourcesRowsetObj final : public tt::Com<SourcesRowsetObj, IRowset_> {
    class ColumnsInfoTearOff final : public IColumnsInfo_ {
        SourcesRowsetObj *p_;
    public:
        explicit ColumnsInfoTearOff(SourcesRowsetObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetColumnInfo(ULONG_PTR *pcColumns, DBCOLUMNINFO_ **prgInfo, WCHAR **ppStringsBuffer) override
        {
            if (!pcColumns || !tt_mem_writable(pcColumns, sizeof(ULONG_PTR)) ||
                !prgInfo || !tt_mem_writable(prgInfo, sizeof(DBCOLUMNINFO_ *)) ||
                !ppStringsBuffer || !tt_mem_writable(ppStringsBuffer, sizeof(WCHAR *)))
                return E_INVALIDARG;
            *pcColumns = 0; *prgInfo = nullptr; *ppStringsBuffer = nullptr;
            static const struct {
                const char16_t *name; ULONG_PTR ord; DWORD flags; ULONG_PTR size; WORD type; BYTE prec; BYTE scale;
            } kCols[6] = {
                { nullptr,                0, 0x00000011u /* FIXED|BOOKMARK */, 4,   19  /* UI4 */,  10,  255 },
                { u"SOURCES_NAME",        1, 0x00000048u /* MAYBENULL|WU */,   128, 130 /* WSTR */, 255, 255 },
                { u"SOURCES_PARSENAME",   2, 0x00000048u,                      128, 130 /* WSTR */, 255, 255 },
                { u"SOURCES_DESCRIPTION", 3, 0x00000048u,                      128, 130 /* WSTR */, 255, 255 },
                { u"SOURCES_TYPE",        4, 0x00000058u /* FIXED|MN|WU */,    2,   18  /* UI2 */,  5,   255 },
                { u"SOURCES_ISPARENT",    5, 0x00000058u,                      2,   11  /* BOOL */, 255, 255 },
            };
            size_t total_chars = 0;
            for (int i = 0; i < 6; i++)
                if (kCols[i].name) total_chars += std::char_traits<char16_t>::length(kCols[i].name) + 1;
            size_t info_sz = sizeof(DBCOLUMNINFO_) * 6, sbuf_sz = total_chars * sizeof(WCHAR);
            DBCOLUMNINFO_ *info = (DBCOLUMNINFO_ *)tt_CoTaskMemAlloc(info_sz);
            WCHAR *sbuf = (WCHAR *)tt_CoTaskMemAlloc(sbuf_sz);
            if (!info || !sbuf) {
                if (info) tt_CoTaskMemFree(info);
                if (sbuf) tt_CoTaskMemFree(sbuf);
                return E_OUTOFMEMORY;
            }
            memset(info, 0, info_sz);
            memset(sbuf, 0, sbuf_sz);
            WCHAR *cur = sbuf;
            for (int i = 0; i < 6; i++) {
                if (kCols[i].name) {
                    size_t n = std::char_traits<char16_t>::length(kCols[i].name);
                    memcpy(cur, kCols[i].name, (n + 1) * sizeof(WCHAR));
                    info[i].pwszName = cur;
                    cur += n + 1;
                }
                info[i].iOrdinal = kCols[i].ord;
                info[i].dwFlags = kCols[i].flags;
                info[i].ulColumnSize = kCols[i].size;
                info[i].wType = kCols[i].type;
                info[i].bPrecision = kCols[i].prec;
                info[i].bScale = kCols[i].scale;
            }
            *pcColumns = 6;
            *prgInfo = info;
            *ppStringsBuffer = sbuf;
            return S_OK;
        }
        HRESULT WINAPI MapColumnIDs(ULONG_PTR cColumnIDs, const DBID_ rgColumnIDs[], ULONG_PTR rgColumns[]) override
        {
            if (cColumnIDs == 0) return S_OK;
            size_t b_in = 0, b_out = 0;
            if (!rgColumnIDs || !rgColumns ||
                !tt::checked_mul((size_t)cColumnIDs, sizeof(DBID_), &b_in) || !tt_mem_readable(rgColumnIDs, b_in) ||
                !tt::checked_mul((size_t)cColumnIDs, sizeof(ULONG_PTR), &b_out) || !tt_mem_writable(rgColumns, b_out))
                return E_INVALIDARG;
            static const char *const kNames[6] = {
                "SOURCES_NAME", "SOURCES_PARSENAME", "SOURCES_DESCRIPTION",
                "SOURCES_TYPE", "SOURCES_ISPARENT", "SOURCES_CLSID"
            };
            ULONG_PTR errs = 0;
            for (ULONG_PTR i = 0; i < cColumnIDs; i++) {
                rgColumns[i] = ~(ULONG_PTR)0; /* DB_INVALIDCOLUMN */
                if ((rgColumnIDs[i].eKind == 1 || rgColumnIDs[i].eKind == 2 || rgColumnIDs[i].eKind == 6) &&
                    rgColumnIDs[i].uName.pwszName) {
                    std::u16string nm;
                    if (safe_read_wstr(rgColumnIDs[i].uName.pwszName, &nm, false)) {
                        for (ULONG_PTR k = 0; k < 6; k++) {
                            if (ascii_ieq_cstr(nm, kNames[k])) { rgColumns[i] = k + 1; break; }
                        }
                    }
                }
                if (rgColumns[i] == ~(ULONG_PTR)0) errs++;
            }
            if (errs == 0) return S_OK;
            return errs == cColumnIDs ? (HRESULT)0x80040E21u /* DB_E_ERRORSOCCURRED */
                                      : (HRESULT)0x00040EDAu /* DB_S_ERRORSOCCURRED */;
        }
    };

    class AccessorTearOff final : public IAccessor_ {
        SourcesRowsetObj *p_;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        ULONG next_h_ = 1;
        struct AccEntry { DWORD flags; std::vector<DBBINDING_> bindings; ULONG refcnt; };
        std::unordered_map<ULONG_PTR, AccEntry> accs_;
    public:
        explicit AccessorTearOff(SourcesRowsetObj *p) : p_(p) {}
        ~AccessorTearOff() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI AddRefAccessor(ULONG_PTR h, DWORD *rc) override
        {
            if (rc && !tt_mem_writable(rc, sizeof(DWORD))) return E_INVALIDARG;
            pthread_mutex_lock(&mu_);
            auto it = accs_.find(h);
            if (it == accs_.end()) { pthread_mutex_unlock(&mu_); return DB_E_BADACCESSORHANDLE_; }
            DWORD n = ++it->second.refcnt;
            pthread_mutex_unlock(&mu_);
            if (rc) *rc = n;
            return S_OK;
        }
        HRESULT WINAPI CreateAccessor(DWORD dwFlags, ULONG_PTR cBindings, const DBBINDING_ rgBindings[],
                                      ULONG_PTR, ULONG_PTR *ph, DWORD rgStatus[]) override
        {
            if (!ph || !tt_mem_writable(ph, sizeof(ULONG_PTR))) return E_INVALIDARG;
            *ph = 0;
            size_t bbytes = 0, sbytes = 0;
            if (cBindings > 0 && (!rgBindings || !tt::checked_mul((size_t)cBindings, sizeof(DBBINDING_), &bbytes) || !tt_mem_readable(rgBindings, bbytes)))
                return E_INVALIDARG;
            if (rgStatus && cBindings > 0 && (!tt::checked_mul((size_t)cBindings, sizeof(DWORD), &sbytes) || !tt_mem_writable(rgStatus, sbytes)))
                return E_INVALIDARG;
            std::vector<DBBINDING_> copy;
            if (cBindings > 0) copy.assign(rgBindings, rgBindings + cBindings);
            if (rgStatus) for (ULONG_PTR i = 0; i < cBindings; i++) rgStatus[i] = 0;
            ULONG_PTR h = (ULONG_PTR)__atomic_fetch_add(&next_h_, 1, __ATOMIC_RELAXED);
            pthread_mutex_lock(&mu_);
            accs_[h] = AccEntry{ dwFlags, std::move(copy), 1 };
            pthread_mutex_unlock(&mu_);
            *ph = h;
            return S_OK;
        }
        HRESULT WINAPI GetBindings(ULONG_PTR h, DWORD *pdwFlags, ULONG_PTR *pcBindings, DBBINDING_ **prgBindings) override
        {
            if (!pdwFlags || !tt_mem_writable(pdwFlags, sizeof(DWORD)) ||
                !pcBindings || !tt_mem_writable(pcBindings, sizeof(ULONG_PTR)) ||
                !prgBindings || !tt_mem_writable(prgBindings, sizeof(DBBINDING_ *)))
                return E_INVALIDARG;
            *pdwFlags = 0; *pcBindings = 0; *prgBindings = nullptr;
            AccEntry snap{};
            pthread_mutex_lock(&mu_);
            auto it = accs_.find(h);
            if (it == accs_.end()) { pthread_mutex_unlock(&mu_); return DB_E_BADACCESSORHANDLE_; }
            snap = it->second;
            pthread_mutex_unlock(&mu_);
            DBBINDING_ *out = nullptr;
            if (!snap.bindings.empty()) {
                out = (DBBINDING_ *)tt_CoTaskMemAlloc(snap.bindings.size() * sizeof(DBBINDING_));
                if (!out) return E_OUTOFMEMORY;
                memcpy(out, snap.bindings.data(), snap.bindings.size() * sizeof(DBBINDING_));
            }
            *pdwFlags = snap.flags;
            *pcBindings = snap.bindings.size();
            *prgBindings = out;
            return S_OK;
        }
        HRESULT WINAPI ReleaseAccessor(ULONG_PTR h, DWORD *rc) override
        {
            if (rc && !tt_mem_writable(rc, sizeof(DWORD))) return E_INVALIDARG;
            pthread_mutex_lock(&mu_);
            auto it = accs_.find(h);
            if (it == accs_.end()) { pthread_mutex_unlock(&mu_); return DB_E_BADACCESSORHANDLE_; }
            DWORD n = --it->second.refcnt;
            if (n == 0) accs_.erase(it);
            pthread_mutex_unlock(&mu_);
            if (rc) *rc = n;
            return S_OK;
        }
    };

    class InfoTearOff final : public IRowsetInfo_ {
        SourcesRowsetObj *p_;
    public:
        explicit InfoTearOff(SourcesRowsetObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetProperties(ULONG, const DBPROPIDSET_ [], ULONG *pc, DBPROPSET_ **prg) override
        {
            if (!pc || !tt_mem_writable(pc, sizeof(ULONG)) || !prg || !tt_mem_writable(prg, sizeof(DBPROPSET_ *)))
                return E_INVALIDARG;
            *pc = 0; *prg = nullptr;
            return S_OK;
        }
        HRESULT WINAPI GetReferencedRowset(ULONG_PTR, const GUID &, IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
            *pp = nullptr;
            return (HRESULT)0x80040E52u; /* DB_E_NOTAREFERENCECOLUMN */
        }
        HRESULT WINAPI GetSpecification(const GUID &riid, IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
            *pp = nullptr;
            if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
            return S_FALSE;
        }
    };

    ColumnsInfoTearOff colinfo_{ this };
    AccessorTearOff acc_{ this };
    InfoTearOff info_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IRowset_) { AddRef(); *out = static_cast<IRowset_ *>(this); return S_OK; }
        if (*riid == IID_IColumnsInfo_) { AddRef(); *out = static_cast<IColumnsInfo_ *>(&colinfo_); return S_OK; }
        if (*riid == IID_IAccessor_) { AddRef(); *out = static_cast<IAccessor_ *>(&acc_); return S_OK; }
        if (*riid == IID_IRowsetInfo_) { AddRef(); *out = static_cast<IRowsetInfo_ *>(&info_); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI AddRefRows(ULONG_PTR, const ULONG_PTR [], DWORD [], DWORD []) override { return S_OK; }
    HRESULT WINAPI GetData(ULONG_PTR, ULONG_PTR, void *pData) override
    {
        if (!pData) return E_INVALIDARG;
        return (HRESULT)0x80040E04u; /* DB_E_BADROWHANDLE: empty sources rowset */
    }
    HRESULT WINAPI GetNextRows(ULONG_PTR, intptr_t, intptr_t, ULONG_PTR *obt, ULONG_PTR **hrows) override
    {
        if (!obt || !tt_mem_writable(obt, sizeof(ULONG_PTR)) ||
            !hrows || !tt_mem_writable(hrows, sizeof(ULONG_PTR *)))
            return E_INVALIDARG;
        *obt = 0;
        return DB_S_ENDOFROWSET_;
    }
    HRESULT WINAPI ReleaseRows(ULONG_PTR, const ULONG_PTR [], DWORD [], DWORD [], DWORD []) override { return S_OK; }
    HRESULT WINAPI RestartPosition(ULONG_PTR) override { return S_OK; }
};

class MsdasqlEnumeratorObj final : public tt::Com<MsdasqlEnumeratorObj, ISourcesRowset_> {
    class InitTearOff final : public IDBInitialize_ {
        MsdasqlEnumeratorObj *p_;
    public:
        explicit InitTearOff(MsdasqlEnumeratorObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI Initialize() override { return S_OK; }
        HRESULT WINAPI Uninitialize() override { return S_OK; }
    };
    InitTearOff init_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISourcesRowset_) {
            AddRef(); *out = static_cast<ISourcesRowset_ *>(this); return S_OK;
        }
        if (*riid == IID_IDBInitialize_) {
            AddRef(); *out = static_cast<IDBInitialize_ *>(&init_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetSourcesRowset(IUnknown *pUnkOuter, const GUID &riid, ULONG, void *, IUnknown **pp) override
    {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        if (!pp || !tt_mem_writable(pp, sizeof(IUnknown *))) return E_INVALIDARG;
        *pp = nullptr;
        auto *rs = new (std::nothrow) SourcesRowsetObj();
        if (!rs) return E_OUTOFMEMORY;
        HRESULT hr = rs->QueryInterface(riid, reinterpret_cast<void **>(pp));
        rs->Release();
        return hr;
    }
};

/* ================================================================== 7. dhtmled.ocx (DHTMLEdit, DHTMLSafe) */

struct IDHTMLSafe_ : IDispatch {
    virtual HRESULT WINAPI ExecCommand(DWORD cmd_id, DWORD options, VARIANT *code_in, VARIANT *code_out) = 0;
    virtual HRESULT WINAPI QueryStatus(DWORD cmd_id, DWORD *status) = 0;
    virtual HRESULT WINAPI SetContextMenu(VARIANT *strings, VARIANT *states) = 0;
    virtual HRESULT WINAPI NewDocument() = 0;
    virtual HRESULT WINAPI LoadURL(BSTR url) = 0;
    virtual HRESULT WINAPI FilterSourceCode(BSTR in, BSTR *out) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI get_DOM(IUnknown **value) = 0;
    virtual HRESULT WINAPI get_DocumentHTML(BSTR *value) = 0;
    virtual HRESULT WINAPI put_DocumentHTML(BSTR html) = 0;
    virtual HRESULT WINAPI get_ActivateApplets(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_ActivateApplets(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ActivateActiveXControls(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_ActivateActiveXControls(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ActivateDTCs(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_ActivateDTCs(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ShowDetails(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_ShowDetails(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ShowBorders(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_ShowBorders(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_Appearance(DWORD *value) = 0;
    virtual HRESULT WINAPI put_Appearance(DWORD value) = 0;
    virtual HRESULT WINAPI get_Scrollbars(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_Scrollbars(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_ScrollbarAppearance(DWORD *value) = 0;
    virtual HRESULT WINAPI put_ScrollbarAppearance(DWORD value) = 0;
    virtual HRESULT WINAPI get_SourceCodePreservation(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_SourceCodePreservation(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_AbsoluteDropMode(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_AbsoluteDropMode(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_SnapToGridX(LONG *value) = 0;
    virtual HRESULT WINAPI put_SnapToGridX(LONG value) = 0;
    virtual HRESULT WINAPI get_SnapToGridY(LONG *value) = 0;
    virtual HRESULT WINAPI put_SnapToGridY(LONG value) = 0;
    virtual HRESULT WINAPI get_SnapToGrid(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_SnapToGrid(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_IsDirty(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI get_CurrentDocumentPath(BSTR *value) = 0;
    virtual HRESULT WINAPI get_BaseURL(BSTR *value) = 0;
    virtual HRESULT WINAPI put_BaseURL(BSTR value) = 0;
    virtual HRESULT WINAPI get_DocumentTitle(BSTR *value) = 0;
    virtual HRESULT WINAPI get_UseDivOnCarriageReturn(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_UseDivOnCarriageReturn(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_Busy(VARIANT_BOOL *value) = 0;
};

struct IDHTMLEdit_ : IDHTMLSafe_ {
    virtual HRESULT WINAPI LoadDocument(VARIANT *path, VARIANT *prompt) = 0;
    virtual HRESULT WINAPI SaveDocument(VARIANT *path, VARIANT *prompt) = 0;
    virtual HRESULT WINAPI PrintDocument(VARIANT *prompt) = 0;
    virtual HRESULT WINAPI get_BrowseMode(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_BrowseMode(VARIANT_BOOL value) = 0;
};

class DHTMLEditObj final : public tt::Com<DHTMLEditObj, IDHTMLEdit_> {
    bool is_edit_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string html_ = u"<HTML><BODY></BODY></HTML>";
    std::u16string base_url_;
    std::u16string doc_path_;
    std::u16string doc_title_;
    VARIANT_BOOL applets_ = VARIANT_FALSE;
    VARIANT_BOOL activex_ = VARIANT_FALSE;
    VARIANT_BOOL dtcs_ = VARIANT_FALSE;
    VARIANT_BOOL details_ = VARIANT_FALSE;
    VARIANT_BOOL borders_ = VARIANT_FALSE;
    VARIANT_BOOL scrollbars_ = VARIANT_TRUE;
    VARIANT_BOOL preserve_ = VARIANT_TRUE;
    VARIANT_BOOL abs_drop_ = VARIANT_FALSE;
    VARIANT_BOOL snap_grid_ = VARIANT_FALSE;
    VARIANT_BOOL dirty_ = VARIANT_FALSE;
    VARIANT_BOOL use_div_ = VARIANT_FALSE;
    VARIANT_BOOL browse_mode_ = VARIANT_FALSE;
    DWORD appearance_ = 1;
    DWORD sb_appearance_ = 1;
    LONG snap_x_ = 50;
    LONG snap_y_ = 50;
    ComBox<IUnknown> dom_;
    ObjectSafetyTearOff<DHTMLEditObj> safety_{ this };
public:
    explicit DHTMLEditObj(bool is_edit) : is_edit_(is_edit) {}
    ~DHTMLEditObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDHTMLSafe_) {
            AddRef(); *out = static_cast<IDHTMLSafe_ *>(this); return S_OK;
        }
        if (is_edit_ && *riid == IID_IDHTMLEdit_) {
            AddRef(); *out = static_cast<IDHTMLEdit_ *>(this); return S_OK;
        }
        if (*riid == IID_IObjectSafety_) {
            AddRef(); *out = static_cast<IObjectSafety_ *>(&safety_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI ExecCommand(DWORD, DWORD, VARIANT *, VARIANT *code_out) override
    {
        if (code_out && !tt_mem_writable(code_out, sizeof(VARIANT))) return E_POINTER;
        if (code_out) tt_VariantInit(code_out);
        return S_OK;
    }
    HRESULT WINAPI QueryStatus(DWORD, DWORD *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(DWORD))) return E_POINTER;
        *status = 0x1; /* DECMDF_SUPPORTED */
        return S_OK;
    }
    HRESULT WINAPI SetContextMenu(VARIANT *, VARIANT *) override { return S_OK; }
    HRESULT WINAPI NewDocument() override
    {
        pthread_mutex_lock(&mu_); html_ = u"<HTML><BODY></BODY></HTML>"; doc_path_.clear(); dirty_ = VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI LoadURL(BSTR url) override
    {
        std::u16string u; if (!safe_read_wstr(url, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); base_url_ = std::move(u); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI FilterSourceCode(BSTR in, BSTR *out) override
    {
        std::u16string u; if (!safe_read_wstr(in, &u, true)) return E_INVALIDARG;
        return copy_bstr_out(u, out);
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI get_DOM(IUnknown **v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(void *))) return E_POINTER;
        *v = nullptr;
        ComBox<IUnknown> cur;
        pthread_mutex_lock(&mu_); cur = dom_; pthread_mutex_unlock(&mu_);
        if (!cur || !cur->ptr) {
            static constexpr GUID CLSID_HTMLDocument_ = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
            static constexpr GUID IID_IHTMLDocument2_ = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
            IUnknown *doc = nullptr;
            HRESULT hr = tt_com_create(CLSID_HTMLDocument_, IID_IHTMLDocument2_, reinterpret_cast<void **>(&doc));
            if (hr < 0 || !doc) hr = tt_com_create(CLSID_HTMLDocument_, IID_IUnknown, reinterpret_cast<void **>(&doc));
            if (hr < 0 || !doc) return hr < 0 ? hr : E_FAIL;
            ComBox<IUnknown> nb = adopt_com(doc);
            pthread_mutex_lock(&mu_);
            if (!dom_ || !dom_->ptr) dom_ = nb;
            cur = dom_;
            pthread_mutex_unlock(&mu_);
        }
        { tt::AppCall app; cur->ptr->AddRef(); }
        *v = cur->ptr;
        return S_OK;
    }
    HRESULT WINAPI get_DocumentHTML(BSTR *v) override { pthread_mutex_lock(&mu_); std::u16string s = html_; pthread_mutex_unlock(&mu_); return copy_bstr_out(s, v); }
    HRESULT WINAPI put_DocumentHTML(BSTR html) override { std::u16string s; if (!safe_read_wstr(html, &s, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); html_ = std::move(s); dirty_ = VARIANT_TRUE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ActivateApplets(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, applets_); return S_OK; }
    HRESULT WINAPI put_ActivateApplets(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); applets_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ActivateActiveXControls(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, activex_); return S_OK; }
    HRESULT WINAPI put_ActivateActiveXControls(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); activex_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ActivateDTCs(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, dtcs_); return S_OK; }
    HRESULT WINAPI put_ActivateDTCs(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); dtcs_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ShowDetails(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, details_); return S_OK; }
    HRESULT WINAPI put_ShowDetails(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); details_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ShowBorders(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, borders_); return S_OK; }
    HRESULT WINAPI put_ShowBorders(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); borders_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Appearance(DWORD *v) override { if (!v || !tt_mem_writable(v, sizeof(DWORD))) return E_POINTER; *v = tt::locked_copy(mu_, appearance_); return S_OK; }
    HRESULT WINAPI put_Appearance(DWORD v) override { pthread_mutex_lock(&mu_); appearance_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Scrollbars(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, scrollbars_); return S_OK; }
    HRESULT WINAPI put_Scrollbars(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); scrollbars_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ScrollbarAppearance(DWORD *v) override { if (!v || !tt_mem_writable(v, sizeof(DWORD))) return E_POINTER; *v = tt::locked_copy(mu_, sb_appearance_); return S_OK; }
    HRESULT WINAPI put_ScrollbarAppearance(DWORD v) override { pthread_mutex_lock(&mu_); sb_appearance_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_SourceCodePreservation(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, preserve_); return S_OK; }
    HRESULT WINAPI put_SourceCodePreservation(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); preserve_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_AbsoluteDropMode(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, abs_drop_); return S_OK; }
    HRESULT WINAPI put_AbsoluteDropMode(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); abs_drop_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_SnapToGridX(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; *v = tt::locked_copy(mu_, snap_x_); return S_OK; }
    HRESULT WINAPI put_SnapToGridX(LONG v) override { pthread_mutex_lock(&mu_); snap_x_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_SnapToGridY(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; *v = tt::locked_copy(mu_, snap_y_); return S_OK; }
    HRESULT WINAPI put_SnapToGridY(LONG v) override { pthread_mutex_lock(&mu_); snap_y_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_SnapToGrid(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, snap_grid_); return S_OK; }
    HRESULT WINAPI put_SnapToGrid(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); snap_grid_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_IsDirty(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, dirty_); return S_OK; }
    HRESULT WINAPI get_CurrentDocumentPath(BSTR *v) override { pthread_mutex_lock(&mu_); std::u16string s = doc_path_; pthread_mutex_unlock(&mu_); return copy_bstr_out(s, v); }
    HRESULT WINAPI get_BaseURL(BSTR *v) override { pthread_mutex_lock(&mu_); std::u16string s = base_url_; pthread_mutex_unlock(&mu_); return copy_bstr_out(s, v); }
    HRESULT WINAPI put_BaseURL(BSTR v) override { std::u16string s; if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); base_url_ = std::move(s); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_DocumentTitle(BSTR *v) override { pthread_mutex_lock(&mu_); std::u16string s = doc_title_; pthread_mutex_unlock(&mu_); return copy_bstr_out(s, v); }
    HRESULT WINAPI get_UseDivOnCarriageReturn(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, use_div_); return S_OK; }
    HRESULT WINAPI put_UseDivOnCarriageReturn(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); use_div_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Busy(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI LoadDocument(VARIANT *path, VARIANT *) override
    {
        if (path) {
            std::u16string u;
            if (variant_to_u16(path, &u) < 0) return E_INVALIDARG;
            pthread_mutex_lock(&mu_); doc_path_ = std::move(u); dirty_ = VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        }
        return S_OK;
    }
    HRESULT WINAPI SaveDocument(VARIANT *, VARIANT *) override { pthread_mutex_lock(&mu_); dirty_ = VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI PrintDocument(VARIANT *) override { return S_OK; }
    HRESULT WINAPI get_BrowseMode(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; *v = tt::locked_copy(mu_, browse_mode_); return S_OK; }
    HRESULT WINAPI put_BrowseMode(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); browse_mode_ = v ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
};

/* ================================================================== 8. msvdsp (2) & mfwmaaec (1) DMO/MFT filters */

struct DMO_MEDIA_TYPE_ {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
};

struct IMediaBuffer_ : IUnknown {
    virtual HRESULT WINAPI SetLength(DWORD cbLength) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *pcbMaxLength) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **ppBuffer, DWORD *pcbLength) = 0;
};

struct DMO_OUTPUT_DATA_BUFFER_ {
    IMediaBuffer_ *pBuffer;
    DWORD dwStatus;
    REFERENCE_TIME rtTimestamp;
    REFERENCE_TIME rtTimelength;
};

struct IMediaObject_ : IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *pcInputStreams, DWORD *pcOutputStreams) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD dwInputStreamIndex, DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD dwOutputStreamIndex, DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI GetInputType(DWORD dwInputStreamIndex, DWORD dwTypeIndex, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetOutputType(DWORD dwOutputStreamIndex, DWORD dwTypeIndex, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD dwInputStreamIndex, const DMO_MEDIA_TYPE_ *pmt, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD dwOutputStreamIndex, const DMO_MEDIA_TYPE_ *pmt, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD dwInputStreamIndex, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD dwOutputStreamIndex, DMO_MEDIA_TYPE_ *pmt) = 0;
    virtual HRESULT WINAPI GetInputSizeInfo(DWORD dwInputStreamIndex, DWORD *pcbSize, DWORD *pcbMaxLookahead, DWORD *pcbAlignment) = 0;
    virtual HRESULT WINAPI GetOutputSizeInfo(DWORD dwOutputStreamIndex, DWORD *pcbSize, DWORD *pcbAlignment) = 0;
    virtual HRESULT WINAPI GetInputMaxLatency(DWORD dwInputStreamIndex, REFERENCE_TIME *prtMaxLatency) = 0;
    virtual HRESULT WINAPI SetInputMaxLatency(DWORD dwInputStreamIndex, REFERENCE_TIME rtMaxLatency) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Discontinuity(DWORD dwInputStreamIndex) = 0;
    virtual HRESULT WINAPI AllocateStreamingResources() = 0;
    virtual HRESULT WINAPI FreeStreamingResources() = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD dwInputStreamIndex, DWORD *dwFlags) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD dwInputStreamIndex, IMediaBuffer_ *pBuffer, DWORD dwFlags,
                                        REFERENCE_TIME rtTimestamp, REFERENCE_TIME rtTimelength) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD dwFlags, DWORD cOutputBufferCount,
                                         DMO_OUTPUT_DATA_BUFFER_ *pOutputBuffers, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI Lock(LONG bLock) = 0;
};

struct MFT_INPUT_STREAM_INFO_ {
    alignas(8) LONGLONG hnsMaxLatency;
    DWORD dwFlags;
    DWORD cbSize;
    DWORD cbMaxLookahead;
    DWORD cbAlignment;
};
static_assert(sizeof(MFT_INPUT_STREAM_INFO_) == 24, "MFT_INPUT_STREAM_INFO ABI size");

struct MFT_OUTPUT_STREAM_INFO_ {
    DWORD dwFlags;
    DWORD cbSize;
    DWORD cbAlignment;
};

struct MFT_OUTPUT_DATA_BUFFER_ {
    DWORD dwStreamID;
    IUnknown *pSample;
    DWORD dwStatus;
    IUnknown *pEvents;
};

struct IMFTransform_ : IUnknown {
    virtual HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) = 0;
    virtual HRESULT WINAPI GetStreamCount(DWORD *inputs, DWORD *outputs) = 0;
    virtual HRESULT WINAPI GetStreamIDs(DWORD in_size, DWORD *inputs, DWORD out_size, DWORD *outputs) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) = 0;
    virtual HRESULT WINAPI GetAttributes(IUnknown **attributes) = 0;
    virtual HRESULT WINAPI GetInputStreamAttributes(DWORD id, IUnknown **attributes) = 0;
    virtual HRESULT WINAPI GetOutputStreamAttributes(DWORD id, IUnknown **attributes) = 0;
    virtual HRESULT WINAPI DeleteInputStream(DWORD id) = 0;
    virtual HRESULT WINAPI AddInputStreams(DWORD streams, DWORD *ids) = 0;
    virtual HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD index, IUnknown **type) = 0;
    virtual HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD index, IUnknown **type) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD id, IUnknown *type, DWORD flags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD id, IUnknown *type, DWORD flags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD id, IUnknown **type) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD id, IUnknown **type) = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOutputStatus(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetOutputBounds(LONGLONG lower, LONGLONG upper) = 0;
    virtual HRESULT WINAPI ProcessEvent(DWORD id, IUnknown *event) = 0;
    virtual HRESULT WINAPI ProcessMessage(DWORD message, ULONG_PTR param) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD id, IUnknown *sample, DWORD flags) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, MFT_OUTPUT_DATA_BUFFER_ *samples, DWORD *status) = 0;
};

TT_GUID(IID_IPropertyStore_, 0x886D8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
struct IPropertyStore_ : IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

class GenericDmoMftObj final : public tt::Com<GenericDmoMftObj, IMediaObject_> {
    DWORD num_in_;
    DWORD num_out_;
    bool has_prop_store_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    struct StoredType {
        bool set = false;
        DMO_MEDIA_TYPE_ mt{};
        std::vector<uint8_t> fmt;
    };
    struct PropHolder {
        PROPVARIANT val{};
        ~PropHolder() { clear_pv(&val); }
    };
    struct StoredProp {
        PROPERTYKEY key{};
        std::shared_ptr<PropHolder> val;
    };
    std::vector<StoredType> in_types_;
    std::vector<StoredType> out_types_;
    std::vector<int64_t> latencies_;
    std::vector<ComBox<IUnknown>> mft_in_types_;
    std::vector<ComBox<IUnknown>> mft_out_types_;
    std::vector<StoredProp> props_;
    std::vector<uint8_t> queued_;
    REFERENCE_TIME queued_ts_ = 0;
    REFERENCE_TIME queued_len_ = 0;
    DWORD queued_flags_ = 0;
    bool has_queued_ = false;
    DWORD aec_rate_ = 0;
    WORD aec_bits_ = 0;
    WORD aec_align_ = 0;

    static constexpr GUID kAecPropFmt = { 0x6f52c567, 0x0360, 0x4bd2, { 0x96, 0x17, 0xcc, 0xbf, 0x14, 0x21, 0xc9, 0x39 } };
    static constexpr GUID kMediaTypeAudio_ = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static constexpr GUID kMediaSubPCM_ = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static constexpr GUID kFormatWfx_ = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

    struct __attribute__((packed)) AecWfx_ {
        WORD wFormatTag, nChannels;
        DWORD nSamplesPerSec, nAvgBytesPerSec;
        WORD nBlockAlign, wBitsPerSample, cbSize;
    };

    static bool valid_aec_wfx(const AecWfx_ &w)
    {
        if (w.wFormatTag != 1 || w.nChannels != 1 || w.wBitsPerSample != 16) return false;
        if (w.nSamplesPerSec != 8000 && w.nSamplesPerSec != 11025 &&
            w.nSamplesPerSec != 16000 && w.nSamplesPerSec != 22050) return false;
        if (w.nBlockAlign != 2 || w.nAvgBytesPerSec != w.nSamplesPerSec * 2u) return false;
        return true;
    }

    static bool valid_aec_dmo_mt(const DMO_MEDIA_TYPE_ *pmt, AecWfx_ *out_wfx)
    {
        if (!pmt || !(pmt->majortype == kMediaTypeAudio_) || !(pmt->subtype == kMediaSubPCM_)) return false;
        if (!(pmt->formattype == kFormatWfx_) || !pmt->pbFormat || pmt->cbFormat < sizeof(AecWfx_)) return false;
        if (!tt_mem_readable(pmt->pbFormat, sizeof(AecWfx_))) return false;
        AecWfx_ w = {};
        memcpy(&w, pmt->pbFormat, sizeof(w));
        if (!valid_aec_wfx(w)) return false;
        if (out_wfx) *out_wfx = w;
        return true;
    }

    static HRESULT make_aec_default_dmo_mt(DMO_MEDIA_TYPE_ *pmt)
    {
        if (!pmt || !tt_mem_writable(pmt, sizeof(*pmt))) return E_POINTER;
        AecWfx_ *w = (AecWfx_ *)tt_CoTaskMemAlloc(sizeof(AecWfx_));
        if (!w) return E_OUTOFMEMORY;
        *w = { 1, 1, 8000, 16000, 2, 16, 0 };
        memset(pmt, 0, sizeof(*pmt));
        pmt->majortype = kMediaTypeAudio_;
        pmt->subtype = kMediaSubPCM_;
        pmt->bFixedSizeSamples = TRUE;
        pmt->bTemporalCompression = FALSE;
        pmt->lSampleSize = 0;
        pmt->formattype = kFormatWfx_;
        pmt->cbFormat = sizeof(AecWfx_);
        pmt->pbFormat = (BYTE *)w;
        return S_OK;
    }

    void init_aec_props()
    {
        auto add_i4 = [this](DWORD pid, LONG v) {
            auto h = std::make_shared<PropHolder>();
            h->val.vt = 3 /* VT_I4 */;
            h->val.lVal = v;
            props_.push_back({ { kAecPropFmt, pid }, std::move(h) });
        };
        auto add_bool = [this](DWORD pid, SHORT v) {
            auto h = std::make_shared<PropHolder>();
            h->val.vt = 11 /* VT_BOOL */;
            h->val.boolVal = v;
            props_.push_back({ { kAecPropFmt, pid }, std::move(h) });
        };
        add_i4(2, 0);          /* SYSTEM_MODE */
        add_bool(3, -1);       /* DMO_SOURCE_MODE */
        add_i4(4, -1);         /* DEVICE_INDEXES */
        add_bool(5, 0);        /* FEATURE_MODE */
        add_i4(6, 0);          /* FEATR_FRAME_SIZE */
        add_i4(7, 256);        /* FEATR_ECHO_LENGTH */
        add_i4(8, 1);          /* FEATR_NS */
        add_bool(9, 0);        /* FEATR_AGC */
        add_i4(10, 0);         /* FEATR_AES */
        add_i4(11, 0);         /* FEATR_VAD */
        add_bool(12, -1);      /* FEATR_CENTER_CLIP */
        add_bool(13, -1);      /* FEATR_NOISE_FILL */
    }

    static void clear_pv(PROPVARIANT *pv) { tt_PropVariantClear(pv); }
    static HRESULT copy_pv(PROPVARIANT *dst, const PROPVARIANT *src) { return tt_PropVariantCopy(dst, src); }

    static HRESULT copy_mt_out(const StoredType &st, DMO_MEDIA_TYPE_ *pmt)
    {
        if (!pmt || !tt_mem_writable(pmt, sizeof(DMO_MEDIA_TYPE_))) return E_POINTER;
        *pmt = st.mt;
        pmt->pUnk = nullptr;
        if (!st.fmt.empty()) {
            BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(st.fmt.size());
            if (!buf) { pmt->cbFormat = 0; pmt->pbFormat = nullptr; return E_OUTOFMEMORY; }
            memcpy(buf, st.fmt.data(), st.fmt.size());
            pmt->cbFormat = (ULONG)st.fmt.size();
            pmt->pbFormat = buf;
        } else {
            pmt->cbFormat = 0;
            pmt->pbFormat = nullptr;
        }
        return S_OK;
    }

    class MftTearOff final : public IMFTransform_ {
        GenericDmoMftObj *p_;
    public:
        explicit MftTearOff(GenericDmoMftObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetStreamLimits(DWORD *imin, DWORD *imax, DWORD *omin, DWORD *omax) override
        {
            if (!imin || !tt_mem_writable(imin, sizeof(DWORD)) || !imax || !tt_mem_writable(imax, sizeof(DWORD)) ||
                !omin || !tt_mem_writable(omin, sizeof(DWORD)) || !omax || !tt_mem_writable(omax, sizeof(DWORD)))
                return E_POINTER;
            *imin = p_->num_in_; *imax = p_->num_in_;
            *omin = p_->num_out_; *omax = p_->num_out_;
            return S_OK;
        }
        HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override { return p_->GetStreamCount(in, out); }
        HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
        {
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3; /* MF_E_INVALIDSTREAMNUMBER */
            if (!info || !tt_mem_writable(info, sizeof(MFT_INPUT_STREAM_INFO_))) return E_POINTER;
            memset(info, 0, sizeof(*info));
            info->cbAlignment = 1;
            return S_OK;
        }
        HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
        {
            if (id >= p_->num_out_) return (HRESULT)0xC00D36B3;
            if (!info || !tt_mem_writable(info, sizeof(MFT_OUTPUT_STREAM_INFO_))) return E_POINTER;
            memset(info, 0, sizeof(*info));
            if (p_->has_prop_store_) {
                info->dwFlags = 1u /* MFT_OUTPUT_STREAM_WHOLE_SAMPLES */;
                pthread_mutex_lock(&p_->mu_);
                bool out_set = !p_->mft_out_types_.empty() && p_->mft_out_types_[0] && p_->mft_out_types_[0]->ptr;
                DWORD rate = p_->aec_rate_;
                WORD bits = p_->aec_bits_, align = p_->aec_align_;
                pthread_mutex_unlock(&p_->mu_);
                if (!out_set) return (HRESULT)0xC00D6D60; /* MF_E_TRANSFORM_TYPE_NOT_SET */
                info->cbSize = 40u * rate * bits / 8000u;
                info->cbAlignment = align;
                return S_OK;
            }
            info->cbAlignment = 1;
            return S_OK;
        }
        HRESULT WINAPI GetAttributes(IUnknown **a) override
        {
            if (a && !tt_mem_writable(a, sizeof(void *))) return E_POINTER;
            if (a) *a = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetInputStreamAttributes(DWORD, IUnknown **a) override
        {
            if (a && !tt_mem_writable(a, sizeof(void *))) return E_POINTER;
            if (a) *a = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetOutputStreamAttributes(DWORD, IUnknown **a) override
        {
            if (a && !tt_mem_writable(a, sizeof(void *))) return E_POINTER;
            if (a) *a = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD, IUnknown **t) override
        {
            if (t && !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
            if (t) *t = nullptr;
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3;
            return MF_E_NO_MORE_TYPES_;
        }
        HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD idx, IUnknown **t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
            *t = nullptr;
            if (id >= p_->num_out_) return (HRESULT)0xC00D36B3;
            if (p_->has_prop_store_ && idx == 0) {
                using create_t = HRESULT (WINAPI *)(IUnknown **);
                using init_t = HRESULT (WINAPI *)(IUnknown *, const DMO_MEDIA_TYPE_ *);
                auto pCreate = lookup_fn<create_t>("mfplat", "MFCreateMediaType");
                auto pInit = lookup_fn<init_t>("mfplat", "MFInitMediaTypeFromAMMediaType");
                if (pCreate && pInit) {
                    DMO_MEDIA_TYPE_ dmt = {};
                    HRESULT hr = make_aec_default_dmo_mt(&dmt);
                    if (hr < 0) return hr;
                    IUnknown *mt = nullptr;
                    hr = pCreate(&mt);
                    if (hr >= 0 && mt) hr = pInit(mt, &dmt);
                    if (dmt.pbFormat) tt_CoTaskMemFree(dmt.pbFormat);
                    if (hr < 0) { if (mt) mt->Release(); return hr; }
                    *t = mt;
                    return S_OK;
                }
            }
            return MF_E_NO_MORE_TYPES_;
        }
        HRESULT WINAPI SetInputType(DWORD id, IUnknown *type, DWORD flags) override
        {
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3;
            if (type && !tt_probe_com_slots(type, {})) return E_INVALIDARG;
            if (flags & 0x1u /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
            if (type) { tt::AppCall app; type->AddRef(); }
            ComBox<IUnknown> nb = adopt_com(type), old;
            pthread_mutex_lock(&p_->mu_);
            old = std::move(p_->mft_in_types_[id]);
            p_->mft_in_types_[id] = std::move(nb);
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetOutputType(DWORD id, IUnknown *type, DWORD flags) override
        {
            if (id >= p_->num_out_) return (HRESULT)0xC00D36B3;
            if (type && !tt_probe_com_slots(type, {})) return E_INVALIDARG;
            AecWfx_ w = {};
            if (p_->has_prop_store_ && type) {
                using to_wfx_t = HRESULT (WINAPI *)(IUnknown *, AecWfx_ **, UINT *, UINT);
                auto pToWfx = lookup_fn<to_wfx_t>("mfplat", "MFCreateWaveFormatExFromMFMediaType");
                if (!pToWfx) return E_FAIL;
                AecWfx_ *pw = nullptr;
                UINT sz = 0;
                HRESULT hr = pToWfx(type, &pw, &sz, 0);
                if (hr < 0 || !pw || sz < sizeof(AecWfx_)) {
                    if (pw) tt_CoTaskMemFree(pw);
                    return (HRESULT)0xC00D36B4; /* MF_E_INVALIDMEDIATYPE */
                }
                w = *pw;
                tt_CoTaskMemFree(pw);
                if (!valid_aec_wfx(w)) return (HRESULT)0xC00D36B4; /* MF_E_INVALIDMEDIATYPE */
            }
            if (flags & 0x1u) return S_OK;
            if (type) { tt::AppCall app; type->AddRef(); }
            ComBox<IUnknown> nb = adopt_com(type), old;
            pthread_mutex_lock(&p_->mu_);
            old = std::move(p_->mft_out_types_[id]);
            p_->mft_out_types_[id] = std::move(nb);
            if (p_->has_prop_store_) {
                p_->aec_rate_ = type ? w.nSamplesPerSec : 0;
                p_->aec_bits_ = type ? w.wBitsPerSample : 0;
                p_->aec_align_ = type ? w.nBlockAlign : 0;
            }
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetInputCurrentType(DWORD id, IUnknown **t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(IUnknown *))) return E_POINTER;
            *t = nullptr;
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3;
            pthread_mutex_lock(&p_->mu_); ComBox<IUnknown> b = p_->mft_in_types_[id]; pthread_mutex_unlock(&p_->mu_);
            if (!b || !b->ptr) return MF_E_TRANSFORM_TYPE_NOT_SET_;
            tt::com_addref_safe(b->ptr); *t = b->ptr; return S_OK;
        }
        HRESULT WINAPI GetOutputCurrentType(DWORD id, IUnknown **t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(IUnknown *))) return E_POINTER;
            *t = nullptr;
            if (id >= p_->num_out_) return (HRESULT)0xC00D36B3;
            pthread_mutex_lock(&p_->mu_); ComBox<IUnknown> b = p_->mft_out_types_[id]; pthread_mutex_unlock(&p_->mu_);
            if (!b || !b->ptr) return MF_E_TRANSFORM_TYPE_NOT_SET_;
            tt::com_addref_safe(b->ptr); *t = b->ptr; return S_OK;
        }
        HRESULT WINAPI GetInputStatus(DWORD id, DWORD *fl) override
        {
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3;
            if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
            *fl = 0x1; /* MFT_INPUT_STATUS_ACCEPT_DATA */
            return S_OK;
        }
        HRESULT WINAPI GetOutputStatus(DWORD *fl) override
        {
            if (p_->has_prop_store_) return E_NOTIMPL;
            if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
            *fl = 0; return S_OK;
        }
        HRESULT WINAPI SetOutputBounds(LONGLONG, LONGLONG) override { return E_NOTIMPL; }
        HRESULT WINAPI ProcessEvent(DWORD, IUnknown *) override { return E_NOTIMPL; }
        HRESULT WINAPI ProcessMessage(DWORD, ULONG_PTR) override { return S_OK; }
        HRESULT WINAPI ProcessInput(DWORD id, IUnknown *sample, DWORD) override
        {
            if (id >= p_->num_in_) return (HRESULT)0xC00D36B3;
            if (!sample || !tt_probe_com_slots(sample, {})) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI ProcessOutput(DWORD, DWORD count, MFT_OUTPUT_DATA_BUFFER_ *samples, DWORD *status) override
        {
            if (status && !tt_mem_writable(status, sizeof(DWORD))) return E_POINTER;
            if (status) *status = 0;
            if (count == 0) return E_INVALIDARG;
            if (p_->has_prop_store_) {
                if (samples && !tt_mem_readable(samples, sizeof(MFT_OUTPUT_DATA_BUFFER_))) return E_POINTER;
                pthread_mutex_lock(&p_->mu_);
                bool out_set = !p_->mft_out_types_.empty() && p_->mft_out_types_[0] && p_->mft_out_types_[0]->ptr;
                pthread_mutex_unlock(&p_->mu_);
                if (!out_set) return (HRESULT)0xC00D6D60; /* MF_E_TRANSFORM_TYPE_NOT_SET */
                return (HRESULT)0x80070490; /* E_PROP_ID_UNSUPPORTED: no capture input device */
            }
            return MF_E_TRANSFORM_NEED_MORE_INPUT_;
        }
    };

    class PropStoreTearOff final : public IPropertyStore_ {
        GenericDmoMftObj *p_;
    public:
        explicit PropStoreTearOff(GenericDmoMftObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetCount(DWORD *cProps) override
        {
            if (!cProps || !tt_mem_writable(cProps, sizeof(DWORD))) return E_POINTER;
            DWORD n = 0; { tt::ScopedLock l(p_->mu_); n = (DWORD)p_->props_.size(); } *cProps = n;
            return S_OK;
        }
        HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
        {
            if (!pkey || !tt_mem_writable(pkey, sizeof(PROPERTYKEY))) return E_POINTER;
            PROPERTYKEY k{};
            pthread_mutex_lock(&p_->mu_);
            if (iProp >= p_->props_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            k = p_->props_[iProp].key;
            pthread_mutex_unlock(&p_->mu_);
            *pkey = k;
            return S_OK;
        }
        HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
        {
            if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY)) || !pv || !tt_mem_writable(pv, sizeof(PROPVARIANT)))
                return E_POINTER;
            PROPERTYKEY want{};
            memcpy(&want, key, sizeof(want));
            memset(pv, 0, sizeof(*pv));
            std::shared_ptr<PropHolder> snap;
            pthread_mutex_lock(&p_->mu_);
            for (const auto &e : p_->props_) {
                if (e.key == want) {
                    snap = e.val;
                    break;
                }
            }
            pthread_mutex_unlock(&p_->mu_);
            if (!snap) return (HRESULT)0xC00D6D66; /* MF_E_TRANSFORM_PROPERTY_PID_NOT_RECOGNIZED */
            return copy_pv(pv, &snap->val);
        }
        HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
        {
            if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY)) || !pv || !tt_mem_readable(pv, sizeof(PROPVARIANT)))
                return E_POINTER;
            PROPERTYKEY want{};
            memcpy(&want, key, sizeof(want));
            VARTYPE expected_vt = 0;
            bool found = false;
            pthread_mutex_lock(&p_->mu_);
            for (const auto &e : p_->props_) {
                if (e.key == want) {
                    found = true;
                    expected_vt = e.val ? e.val->val.vt : 0;
                    break;
                }
            }
            pthread_mutex_unlock(&p_->mu_);
            if (!found) return (HRESULT)0xC00D6D66; /* MF_E_TRANSFORM_PROPERTY_PID_NOT_RECOGNIZED */
            if (pv->vt != expected_vt) return (HRESULT)0xC00D6D67; /* MF_E_TRANSFORM_PROPERTY_VARIANT_TYPE_WRONG */
            if (expected_vt == 11 /* VT_BOOL */ && pv->boolVal != 0 && pv->boolVal != -1)
                return (HRESULT)0xC00D6D6B; /* MF_E_TRANSFORM_PROPERTY_VALUE_OUT_OF_RANGE */
            auto holder = std::make_shared<PropHolder>();
            HRESULT hr = copy_pv(&holder->val, pv);
            if (hr < 0) return hr;
            std::shared_ptr<PropHolder> old;
            pthread_mutex_lock(&p_->mu_);
            for (auto &e : p_->props_) {
                if (e.key == want) {
                    old = std::move(e.val);
                    e.val = std::move(holder);
                    pthread_mutex_unlock(&p_->mu_);
                    return S_OK;
                }
            }
            pthread_mutex_unlock(&p_->mu_);
            return (HRESULT)0xC00D6D66;
        }
        HRESULT WINAPI Commit() override { return S_OK; }
    };

    MftTearOff mft_{ this };
    PropStoreTearOff ps_{ this };
public:
    GenericDmoMftObj(DWORD nin, DWORD nout, bool has_prop_store = false)
        : num_in_(nin), num_out_(nout), has_prop_store_(has_prop_store), in_types_(nin), out_types_(nout), latencies_(nin, 0),
          mft_in_types_(nin), mft_out_types_(nout)
    {
        if (has_prop_store_) init_aec_props();
    }
    ~GenericDmoMftObj()
    {
        props_.clear();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IMediaObject_) {
            AddRef(); *out = static_cast<IMediaObject_ *>(this); return S_OK;
        }
        if (*riid == IID_IMFTransform_) {
            AddRef(); *out = static_cast<IMFTransform_ *>(&mft_); return S_OK;
        }
        if (has_prop_store_ && *riid == IID_IPropertyStore_) {
            AddRef(); *out = static_cast<IPropertyStore_ *>(&ps_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !tt_mem_writable(in, sizeof(DWORD)) || !out || !tt_mem_writable(out, sizeof(DWORD)))
            return E_POINTER;
        *in = num_in_; *out = num_out_;
        return S_OK;
    }
    HRESULT WINAPI GetInputStreamInfo(DWORD idx, DWORD *fl) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
        *fl = 0; return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD idx, DWORD *fl) override
    {
        if (idx >= num_out_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
        *fl = has_prop_store_ ? 1u /* DMO_OUTPUT_STREAMF_WHOLE_SAMPLES */ : 0u;
        return S_OK;
    }
    HRESULT WINAPI GetInputType(DWORD idx, DWORD, DMO_MEDIA_TYPE_ *) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        return DMO_E_NO_MORE_ITEMS_;
    }
    HRESULT WINAPI GetOutputType(DWORD idx, DWORD type_idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx >= num_out_) return DMO_E_INVALIDSTREAMINDEX_;
        if (has_prop_store_ && type_idx == 0) {
            if (!pmt) return S_OK;
            return make_aec_default_dmo_mt(pmt);
        }
        return DMO_E_NO_MORE_ITEMS_;
    }
    HRESULT WINAPI SetInputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (flags & 0x2u /* DMO_SET_TYPEF_CLEAR */) {
            pthread_mutex_lock(&mu_); in_types_[idx] = StoredType{}; pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (!pmt || !tt_mem_readable(pmt, sizeof(DMO_MEDIA_TYPE_))) return E_POINTER;
        StoredType st;
        st.set = true;
        memcpy(&st.mt, pmt, sizeof(st.mt));
        if (st.mt.cbFormat > 0) {
            if (st.mt.cbFormat > kMaxStreamBytes || !st.mt.pbFormat || !tt_mem_readable(st.mt.pbFormat, st.mt.cbFormat))
                return E_INVALIDARG;
            st.fmt.assign(st.mt.pbFormat, st.mt.pbFormat + st.mt.cbFormat);
        }
        if (!(flags & 0x1u /* DMO_SET_TYPEF_TEST_ONLY */)) {
            pthread_mutex_lock(&mu_); in_types_[idx] = std::move(st); pthread_mutex_unlock(&mu_);
        }
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD idx, const DMO_MEDIA_TYPE_ *pmt, DWORD flags) override
    {
        if (idx >= num_out_) return DMO_E_INVALIDSTREAMINDEX_;
        if (flags & 0x2u) {
            pthread_mutex_lock(&mu_); out_types_[idx] = StoredType{}; pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (!pmt || !tt_mem_readable(pmt, sizeof(DMO_MEDIA_TYPE_))) return E_POINTER;
        StoredType st;
        st.set = true;
        memcpy(&st.mt, pmt, sizeof(st.mt));
        AecWfx_ w = {};
        if (has_prop_store_ && !valid_aec_dmo_mt(&st.mt, &w))
            return (flags & 0x1u) ? S_FALSE : (HRESULT)0x80040205; /* DMO_E_TYPE_NOT_ACCEPTED */
        if (st.mt.cbFormat > 0) {
            if (st.mt.cbFormat > kMaxStreamBytes || !st.mt.pbFormat || !tt_mem_readable(st.mt.pbFormat, st.mt.cbFormat))
                return E_INVALIDARG;
            st.fmt.assign(st.mt.pbFormat, st.mt.pbFormat + st.mt.cbFormat);
        }
        if (!(flags & 0x1u)) {
            pthread_mutex_lock(&mu_);
            out_types_[idx] = std::move(st);
            if (has_prop_store_) { aec_rate_ = w.nSamplesPerSec; aec_bits_ = w.wBitsPerSample; aec_align_ = w.nBlockAlign; }
            pthread_mutex_unlock(&mu_);
        }
        return S_OK;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        pthread_mutex_lock(&mu_);
        if (!in_types_[idx].set) { pthread_mutex_unlock(&mu_); return DMO_E_TYPE_NOT_SET_; }
        StoredType snap = in_types_[idx];
        pthread_mutex_unlock(&mu_);
        return copy_mt_out(snap, pmt);
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD idx, DMO_MEDIA_TYPE_ *pmt) override
    {
        if (idx >= num_out_) return DMO_E_INVALIDSTREAMINDEX_;
        pthread_mutex_lock(&mu_);
        if (!out_types_[idx].set) { pthread_mutex_unlock(&mu_); return DMO_E_TYPE_NOT_SET_; }
        StoredType snap = out_types_[idx];
        pthread_mutex_unlock(&mu_);
        return copy_mt_out(snap, pmt);
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD idx, DWORD *sz, DWORD *look, DWORD *align) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!sz || !tt_mem_writable(sz, sizeof(DWORD)) ||
            !look || !tt_mem_writable(look, sizeof(DWORD)) ||
            !align || !tt_mem_writable(align, sizeof(DWORD))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool ready = in_types_[idx].set;
        DWORD sample_sz = in_types_[idx].mt.lSampleSize;
        pthread_mutex_unlock(&mu_);
        if (!ready) return DMO_E_TYPE_NOT_SET_;
        *sz = sample_sz ? sample_sz : 1;
        *look = 0;
        *align = 1;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD idx, DWORD *sz, DWORD *align) override
    {
        if (idx >= num_out_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!sz || !tt_mem_writable(sz, sizeof(DWORD)) || !align || !tt_mem_writable(align, sizeof(DWORD)))
            return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool ready = out_types_[idx].set;
        DWORD sample_sz = out_types_[idx].mt.lSampleSize;
        DWORD rate = aec_rate_;
        WORD bits = aec_bits_, al = aec_align_;
        pthread_mutex_unlock(&mu_);
        if (!ready) return DMO_E_TYPE_NOT_SET_;
        if (has_prop_store_) {
            *sz = 40u * rate * bits / 8000u;
            *align = al ? al : 1u;
            return S_OK;
        }
        *sz = sample_sz ? sample_sz : 1;
        *align = 1;
        return S_OK;
    }
    HRESULT WINAPI GetInputMaxLatency(DWORD idx, REFERENCE_TIME *lat) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!lat || !tt_mem_writable(lat, sizeof(REFERENCE_TIME))) return E_POINTER;
        *lat = tt::locked_copy(mu_, latencies_[idx]);
        return S_OK;
    }
    HRESULT WINAPI SetInputMaxLatency(DWORD idx, REFERENCE_TIME lat) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        pthread_mutex_lock(&mu_); latencies_[idx] = lat; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        pthread_mutex_lock(&mu_); queued_.clear(); has_queued_ = false; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Discontinuity(DWORD idx) override { return idx < num_in_ ? S_OK : DMO_E_INVALIDSTREAMINDEX_; }
    HRESULT WINAPI AllocateStreamingResources() override
    {
        if (has_prop_store_) {
            pthread_mutex_lock(&mu_);
            bool ready = !out_types_.empty() && out_types_[0].set;
            pthread_mutex_unlock(&mu_);
            if (!ready) return DMO_E_TYPE_NOT_SET_;
        }
        return S_OK;
    }
    HRESULT WINAPI FreeStreamingResources() override { return S_OK; }
    HRESULT WINAPI GetInputStatus(DWORD idx, DWORD *fl) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
        *fl = tt::locked_copy(mu_, has_queued_) ? 0u : 1u /* DMO_INPUT_STATUSF_ACCEPT_DATA */;
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD idx, IMediaBuffer_ *buf, DWORD flags, REFERENCE_TIME ts, REFERENCE_TIME len) override
    {
        if (idx >= num_in_) return DMO_E_INVALIDSTREAMINDEX_;
        if (!buf || !tt_probe_com_slots(buf, {5})) return E_POINTER;
        BYTE *ptr = nullptr;
        DWORD cb = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->GetBufferAndLength(&ptr, &cb); }
        if (hr < 0) return hr;
        if (cb > kMaxStreamBytes) return E_OUTOFMEMORY;
        if (cb > 0 && (!ptr || !tt_mem_readable(ptr, cb))) return E_INVALIDARG;
        std::vector<uint8_t> tmp;
        if (cb > 0) tmp.assign(ptr, ptr + cb);
        pthread_mutex_lock(&mu_);
        if (has_queued_) { pthread_mutex_unlock(&mu_); return DMO_E_NOTACCEPTING_; }
        queued_ = std::move(tmp);
        queued_ts_ = ts; queued_len_ = len; queued_flags_ = flags; has_queued_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, DMO_OUTPUT_DATA_BUFFER_ *out, DWORD *status) override
    {
        if (status && !tt_mem_writable(status, sizeof(DWORD))) return E_POINTER;
        if (status) *status = 0;
        if (count < num_out_) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(DMO_OUTPUT_DATA_BUFFER_), &bytes)) return E_INVALIDARG;
        if (count > 0 && (!out || !tt_mem_writable(out, bytes))) return E_POINTER;
        for (DWORD i = 0; i < count; i++) out[i].dwStatus = 0;

        if (has_prop_store_) {
            pthread_mutex_lock(&mu_);
            bool ready = !out_types_.empty() && out_types_[0].set;
            pthread_mutex_unlock(&mu_);
            if (!ready) return DMO_E_TYPE_NOT_SET_;
            if (count > 0 && !out[0].pBuffer) return (HRESULT)0x80070490; /* E_PROP_ID_UNSUPPORTED */
        }

        IMediaBuffer_ *dst_buf = (count > 0) ? out[0].pBuffer : nullptr;
        if (dst_buf && !tt_probe_com_slots(dst_buf, {3, 4, 5})) return E_POINTER;
        if (count > 0 && !dst_buf && !(flags & 0x1u)) return S_FALSE;

        BYTE *dst = nullptr;
        DWORD cur = 0, max_len = 0;
        if (dst_buf) {
            HRESULT hr;
            { tt::AppCall app; hr = dst_buf->GetMaxLength(&max_len); }
            if (hr < 0) return hr;
            { tt::AppCall app; hr = dst_buf->GetBufferAndLength(&dst, &cur); }
            if (hr < 0) return hr;
            if (cur > max_len) return E_INVALIDARG;
        }

        std::vector<uint8_t> data;
        REFERENCE_TIME ts = 0, len = 0;
        DWORD fl = 0;
        bool synth_aec = false;
        DWORD aec_rate = 16000, aec_samples = 160, aec_frame_bytes = 0;
        pthread_mutex_lock(&mu_);
        if (!has_queued_) {
            if (has_prop_store_ && dst_buf && !out_types_.empty() && out_types_[0].set && out_types_[0].fmt.size() >= 18) {
                WORD ch = 0, bits = 0;
                DWORD rate = 0;
                memcpy(&ch, out_types_[0].fmt.data() + 2, 2);
                memcpy(&rate, out_types_[0].fmt.data() + 4, 4);
                memcpy(&bits, out_types_[0].fmt.data() + 14, 2);
                bool feat_mode = false;
                LONG feat_frame = 0;
                static constexpr GUID kAecFmt = { 0x6f52c567, 0x0360, 0x4bd2, { 0x96, 0x17, 0xcc, 0xbf, 0x14, 0x21, 0xc9, 0x39 } };
                for (const auto &e : props_) {
                    if (e.key.fmtid == kAecFmt && e.val) {
                        if (e.key.pid == 5 && e.val->val.vt == 11 /* VT_BOOL */) feat_mode = (e.val->val.boolVal != 0);
                        else if (e.key.pid == 6 && e.val->val.vt == 3 /* VT_I4 */) feat_frame = e.val->val.lVal;
                    }
                }
                DWORD sample_sz = (ch && bits >= 8) ? (DWORD)ch * (DWORD)(bits / 8u) : 2u;
                DWORD fsamp = (feat_mode && feat_frame > 0) ? (DWORD)feat_frame :
                              (rate == 8000 ? 80u : rate == 11025 ? 128u : rate == 16000 ? 160u : rate == 22050 ? 256u : (rate ? rate / 100u : 160u));
                if (fsamp > 0 && fsamp <= 65536u && sample_sz > 0 && sample_sz <= 64u) {
                    synth_aec = true;
                    aec_rate = rate ? rate : 16000u;
                    aec_samples = fsamp;
                    aec_frame_bytes = fsamp * sample_sz;
                }
            }
            pthread_mutex_unlock(&mu_);
            if (!synth_aec) return S_FALSE;
            if (max_len - cur < aec_frame_bytes) return E_FAIL;
            if (!dst || !tt_mem_writable(dst + cur, aec_frame_bytes)) return E_POINTER;
            memset(dst + cur, 0, aec_frame_bytes);
            HRESULT hr;
            { tt::AppCall app; hr = dst_buf->SetLength(cur + aec_frame_bytes); }
            if (hr < 0) return hr;
            uint64_t dur = (uint64_t)aec_samples * 10000000ull / aec_rate;
            if (cur > 0) {
                out[0].rtTimelength = (REFERENCE_TIME)((uint64_t)out[0].rtTimelength + dur);
            } else {
                out[0].rtTimelength = (REFERENCE_TIME)dur;
                uint64_t now = tt_qpc_fast_100ns();
                out[0].rtTimestamp = (REFERENCE_TIME)(now > 1 ? now - 1 : 0);
            }
            return S_OK;
        }
        if (dst_buf) {
            if (max_len < queued_.size()) {
                pthread_mutex_unlock(&mu_);
                return (HRESULT)0x8007007A; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
            }
            if (!queued_.empty() && (!dst || !tt_mem_writable(dst, queued_.size()))) {
                pthread_mutex_unlock(&mu_);
                return E_POINTER;
            }
        }
        data = std::move(queued_);
        ts = queued_ts_; len = queued_len_; fl = queued_flags_;
        has_queued_ = false;
        pthread_mutex_unlock(&mu_);

        if (count > 0) {
            out[0].dwStatus = fl & 0x7u;
            out[0].rtTimestamp = ts;
            out[0].rtTimelength = len;
            if (dst_buf) {
                if (!data.empty()) memcpy(dst, data.data(), data.size());
                HRESULT hr;
                { tt::AppCall app; hr = dst_buf->SetLength((DWORD)data.size()); }
                if (hr < 0) return hr;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Lock(LONG) override { return S_OK; }
};

/* ================================================================== 9. objsel (DsObjectPicker) */

struct DSOP_INIT_INFO_ {
    ULONG cbSize;
    const WCHAR *pwzTargetComputer;
    ULONG cDsScopeInfos;
    void *aDsScopeInfos;
    ULONG flOptions;
    ULONG cAttributesToFetch;
    const WCHAR **apwzAttributeNames;
};

struct IDsObjectPicker_ : IUnknown {
    virtual HRESULT WINAPI Initialize(DSOP_INIT_INFO_ *pInitInfo) = 0;
    virtual HRESULT WINAPI InvokeDialog(HANDLE hwndParent, IUnknown **ppdoSelections) = 0;
};

class DsObjectPickerObj final : public tt::Com<DsObjectPickerObj, IDsObjectPicker_> {
    bool initialized_ = false;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDsObjectPicker_) {
            AddRef(); *out = static_cast<IDsObjectPicker_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(DSOP_INIT_INFO_ *pInitInfo) override
    {
        if (!pInitInfo || !tt_mem_readable(pInitInfo, sizeof(DSOP_INIT_INFO_))) return E_INVALIDARG;
        if (pInitInfo->cbSize < sizeof(DSOP_INIT_INFO_)) return E_INVALIDARG;
        if (pInitInfo->cDsScopeInfos == 0 || !pInitInfo->aDsScopeInfos) return E_INVALIDARG;
        __atomic_store_n(&initialized_, true, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI InvokeDialog(HANDLE, IUnknown **ppdoSelections) override
    {
        if (!ppdoSelections || !tt_mem_writable(ppdoSelections, sizeof(IUnknown *))) return E_POINTER;
        *ppdoSelections = nullptr;
        if (!__atomic_load_n(&initialized_, __ATOMIC_ACQUIRE)) return E_UNEXPECTED_;
        return S_FALSE; /* user canceled */
    }
};

/* ================================================================== 10. rtscom (RealTimeStylus) */

struct IRealTimeStylus_ : IUnknown {
    virtual HRESULT WINAPI get_Enabled(BOOL *pfEnable) = 0;
    virtual HRESULT WINAPI put_Enabled(BOOL fEnable) = 0;
    virtual HRESULT WINAPI get_HWND(ULONG_PTR *phwnd) = 0;
    virtual HRESULT WINAPI put_HWND(ULONG_PTR hwnd) = 0;
    virtual HRESULT WINAPI get_WindowInputRectangle(RECT_ *prcWndInputRect) = 0;
    virtual HRESULT WINAPI put_WindowInputRectangle(const RECT_ *prcWndInputRect) = 0;
    virtual HRESULT WINAPI AddStylusSyncPlugin(ULONG iIndex, IUnknown *piPlugin) = 0;
    virtual HRESULT WINAPI RemoveStylusSyncPlugin(ULONG iIndex, IUnknown **ppiPlugin) = 0;
    virtual HRESULT WINAPI RemoveAllStylusSyncPlugins() = 0;
    virtual HRESULT WINAPI GetStylusSyncPlugin(ULONG iIndex, IUnknown **ppiPlugin) = 0;
    virtual HRESULT WINAPI GetStylusSyncPluginCount(ULONG *pcPlugins) = 0;
    virtual HRESULT WINAPI AddStylusAsyncPlugin(ULONG iIndex, IUnknown *piPlugin) = 0;
    virtual HRESULT WINAPI RemoveStylusAsyncPlugin(ULONG iIndex, IUnknown **ppiPlugin) = 0;
    virtual HRESULT WINAPI RemoveAllStylusAsyncPlugins() = 0;
    virtual HRESULT WINAPI GetStylusAsyncPlugin(ULONG iIndex, IUnknown **ppiPlugin) = 0;
    virtual HRESULT WINAPI GetStylusAsyncPluginCount(ULONG *pcPlugins) = 0;
    virtual HRESULT WINAPI get_ChildRealTimeStylusPlugin(IRealTimeStylus_ **ppiRTS) = 0;
    virtual HRESULT WINAPI putref_ChildRealTimeStylusPlugin(IRealTimeStylus_ *piRTS) = 0;
    virtual HRESULT WINAPI AddCustomStylusDataToQueue(DWORD sq, const GUID *pGuidId, ULONG cbData, BYTE *pbData) = 0;
    virtual HRESULT WINAPI ClearStylusQueues() = 0;
    virtual HRESULT WINAPI SetAllTabletsMode(BOOL fUseMouseForInput) = 0;
    virtual HRESULT WINAPI SetSingleTabletMode(IUnknown *piTablet) = 0;
    virtual HRESULT WINAPI GetTablet(IUnknown **ppiSingleTablet) = 0;
    virtual HRESULT WINAPI GetTabletContextIdFromTablet(IUnknown *piTablet, ULONG *ptcid) = 0;
    virtual HRESULT WINAPI GetTabletFromTabletContextId(ULONG tcid, IUnknown **ppiTablet) = 0;
    virtual HRESULT WINAPI GetAllTabletContextIds(ULONG *pcTcidCount, ULONG **ppTcids) = 0;
    virtual HRESULT WINAPI GetStyluses(IUnknown **ppiInkCursors) = 0;
    virtual HRESULT WINAPI GetStylusForId(DWORD sid, IUnknown **ppiInkCursor) = 0;
    virtual HRESULT WINAPI SetDesiredPacketDescription(ULONG cProperties, const GUID *pPropertyGuids) = 0;
    virtual HRESULT WINAPI GetDesiredPacketDescription(ULONG *pcProperties, GUID **ppPropertyGuids) = 0;
    virtual HRESULT WINAPI GetPacketDescriptionData(ULONG tcid, float *pfScaleX, float *pfScaleY,
                                                    ULONG *pcPacketProperties, void **ppPacketProperties) = 0;
};

struct IInkCursors_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) = 0;
    virtual HRESULT WINAPI Item(LONG idx, IUnknown **cursor) = 0;
};

class EmptyInkCursorsObj final : public tt::Com<EmptyInkCursorsObj, IInkCursors_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IInkCursors_) {
            AddRef(); *out = static_cast<IInkCursors_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return default_get_type_info(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = { { "Count", 1 }, { "_NewEnum", -4 }, { "Item", 0 } };
        return dispatch_get_ids(kTbl, 3, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if (id == 1 && (flags & DISPATCH_PROPERTYGET_)) {
            if (res) { res->vt = VT_I4; res->lVal = 0; }
            return S_OK;
        }
        if (id == -4 && (flags & DISPATCH_PROPERTYGET_)) {
            IUnknown *en = nullptr;
            HRESULT hr = get__NewEnum(&en);
            if (hr >= 0) { if (res) { res->vt = VT_UNKNOWN; res->punkVal = en; } else en->Release(); }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_Count(LONG *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(LONG))) return E_POINTER;
        *c = 0;
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        auto *en = new (std::nothrow) SimpleEnumVariantObj({});
        if (!en) return E_OUTOFMEMORY;
        *ppEnum = static_cast<IUnknown *>(en);
        return S_OK;
    }
    HRESULT WINAPI Item(LONG, IUnknown **cursor) override
    {
        if (!cursor || !tt_mem_writable(cursor, sizeof(void *))) return E_POINTER;
        *cursor = nullptr;
        return E_INVALIDARG;
    }
};

class RealTimeStylusObj final : public tt::Com<RealTimeStylusObj, IRealTimeStylus_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    BOOL enabled_ = FALSE;
    ULONG_PTR hwnd_ = 0;
    RECT_ rect_ = { 0, 0, 0, 0 };
    std::vector<ComBox<IUnknown>> sync_plugins_;
    std::vector<ComBox<IUnknown>> async_plugins_;
    ComBox<IRealTimeStylus_> child_rts_;
    std::vector<GUID> packet_props_;
public:
    ~RealTimeStylusObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IRealTimeStylus_) {
            AddRef(); *out = static_cast<IRealTimeStylus_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IRealTimeStylus_ *>(this), *riid, out);
    }
    HRESULT WINAPI get_Enabled(BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BOOL))) return E_POINTER;
        *p = tt::locked_copy(mu_, enabled_); return S_OK;
    }
    HRESULT WINAPI put_Enabled(BOOL v) override { pthread_mutex_lock(&mu_); enabled_ = v ? TRUE : FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_HWND(ULONG_PTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(ULONG_PTR))) return E_POINTER;
        *p = tt::locked_copy(mu_, hwnd_); return S_OK;
    }
    HRESULT WINAPI put_HWND(ULONG_PTR h) override { pthread_mutex_lock(&mu_); hwnd_ = h; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_WindowInputRectangle(RECT_ *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(RECT_))) return E_POINTER;
        *r = tt::locked_copy(mu_, rect_); return S_OK;
    }
    HRESULT WINAPI put_WindowInputRectangle(const RECT_ *r) override
    {
        if (!r || !tt_mem_readable(r, sizeof(RECT_))) return E_POINTER;
        RECT_ rv{};
        memcpy(&rv, r, sizeof(rv));
        pthread_mutex_lock(&mu_); rect_ = rv; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI AddStylusSyncPlugin(ULONG idx, IUnknown *p) override
    {
        if (!p || !tt_probe_com_slots(p, {})) return E_INVALIDARG;
        { tt::AppCall app; p->AddRef(); }
        ComBox<IUnknown> box = adopt_com(p);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        if (idx > sync_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        sync_plugins_.insert(sync_plugins_.begin() + (ptrdiff_t)idx, std::move(box));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RemoveStylusSyncPlugin(ULONG idx, IUnknown **pp) override
    {
        if (pp && !tt_mem_writable(pp, sizeof(IUnknown *))) return E_POINTER;
        ComBox<IUnknown> removed;
        pthread_mutex_lock(&mu_);
        if (idx >= sync_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        removed = std::move(sync_plugins_[idx]);
        sync_plugins_.erase(sync_plugins_.begin() + (ptrdiff_t)idx);
        pthread_mutex_unlock(&mu_);
        if (pp) {
            ComBoxPin r_pin(std::move(removed));
            if (r_pin) { tt::AppCall app; r_pin.ptr()->AddRef(); }
            *pp = r_pin.ptr();
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveAllStylusSyncPlugins() override
    {
        std::vector<ComBox<IUnknown>> old;
        pthread_mutex_lock(&mu_); old.swap(sync_plugins_); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetStylusSyncPlugin(ULONG idx, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IUnknown *))) return E_POINTER;
        *pp = nullptr;
        ComBox<IUnknown> b;
        pthread_mutex_lock(&mu_);
        if (idx >= sync_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        b = sync_plugins_[idx];
        pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *pp = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI GetStylusSyncPluginCount(ULONG *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(ULONG))) return E_POINTER;
        ULONG n = 0; { tt::ScopedLock l(mu_); n = (ULONG)sync_plugins_.size(); } *c = n;
        return S_OK;
    }
    HRESULT WINAPI AddStylusAsyncPlugin(ULONG idx, IUnknown *p) override
    {
        if (!p || !tt_probe_com_slots(p, {})) return E_INVALIDARG;
        { tt::AppCall app; p->AddRef(); }
        ComBox<IUnknown> box = adopt_com(p);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        if (idx > async_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        async_plugins_.insert(async_plugins_.begin() + (ptrdiff_t)idx, std::move(box));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RemoveStylusAsyncPlugin(ULONG idx, IUnknown **pp) override
    {
        if (pp && !tt_mem_writable(pp, sizeof(IUnknown *))) return E_POINTER;
        ComBox<IUnknown> removed;
        pthread_mutex_lock(&mu_);
        if (idx >= async_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        removed = std::move(async_plugins_[idx]);
        async_plugins_.erase(async_plugins_.begin() + (ptrdiff_t)idx);
        pthread_mutex_unlock(&mu_);
        if (pp) {
            ComBoxPin r_pin(std::move(removed));
            if (r_pin) { tt::AppCall app; r_pin.ptr()->AddRef(); }
            *pp = r_pin.ptr();
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveAllStylusAsyncPlugins() override
    {
        std::vector<ComBox<IUnknown>> old;
        pthread_mutex_lock(&mu_); old.swap(async_plugins_); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetStylusAsyncPlugin(ULONG idx, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IUnknown *))) return E_POINTER;
        *pp = nullptr;
        ComBox<IUnknown> b;
        pthread_mutex_lock(&mu_);
        if (idx >= async_plugins_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        b = async_plugins_[idx];
        pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *pp = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI GetStylusAsyncPluginCount(ULONG *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(ULONG))) return E_POINTER;
        ULONG n = 0; { tt::ScopedLock l(mu_); n = (ULONG)async_plugins_.size(); } *c = n;
        return S_OK;
    }
    HRESULT WINAPI get_ChildRealTimeStylusPlugin(IRealTimeStylus_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IRealTimeStylus_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<IRealTimeStylus_> b = child_rts_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *pp = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI putref_ChildRealTimeStylusPlugin(IRealTimeStylus_ *p) override
    {
        if (p && !tt_probe_com_slots(p, {})) return E_INVALIDARG;
        if (p) { tt::AppCall app; p->AddRef(); }
        ComBox<IRealTimeStylus_> nb = adopt_com(p), old;
        if (p && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(child_rts_); child_rts_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddCustomStylusDataToQueue(DWORD, const GUID *g, ULONG cb, BYTE *pb) override
    {
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        if (cb > 0x7FFFu) return E_INVALIDARG;
        if (cb > 0 && (!pb || !tt_mem_readable(pb, cb))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI ClearStylusQueues() override { return S_OK; }
    HRESULT WINAPI SetAllTabletsMode(BOOL) override { return S_OK; }
    HRESULT WINAPI SetSingleTabletMode(IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetTablet(IUnknown **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER; *pp = nullptr; return E_FAIL; }
    HRESULT WINAPI GetTabletContextIdFromTablet(IUnknown *, ULONG *p) override { if (!p || !tt_mem_writable(p, sizeof(ULONG))) return E_POINTER; *p = 0; return E_FAIL; }
    HRESULT WINAPI GetTabletFromTabletContextId(ULONG, IUnknown **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER; *pp = nullptr; return E_FAIL; }
    HRESULT WINAPI GetAllTabletContextIds(ULONG *pc, ULONG **pp) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(ULONG)) || !pp || !tt_mem_writable(pp, sizeof(ULONG *))) return E_POINTER;
        *pc = 0; *pp = nullptr; return S_OK;
    }
    HRESULT WINAPI GetStyluses(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        auto *c = new (std::nothrow) EmptyInkCursorsObj();
        if (!c) return E_OUTOFMEMORY;
        *pp = static_cast<IInkCursors_ *>(c);
        return S_OK;
    }
    HRESULT WINAPI GetStylusForId(DWORD, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        return E_INVALIDARG;
    }
    HRESULT WINAPI SetDesiredPacketDescription(ULONG c, const GUID *g) override
    {
        if (c > 32) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(GUID), &bytes)) return E_INVALIDARG;
        if (c > 0 && (!g || !tt_mem_readable(g, bytes))) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (c > 0) packet_props_.assign(g, g + c);
        else packet_props_.clear();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetDesiredPacketDescription(ULONG *pc, GUID **pp) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(ULONG)) || !pp || !tt_mem_writable(pp, sizeof(GUID *))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::vector<GUID> snap = packet_props_; pthread_mutex_unlock(&mu_);
        *pc = (ULONG)snap.size();
        if (snap.empty()) { *pp = nullptr; return S_OK; }
        GUID *out = (GUID *)tt_CoTaskMemAlloc(snap.size() * sizeof(GUID));
        if (!out) return E_OUTOFMEMORY;
        memcpy(out, snap.data(), snap.size() * sizeof(GUID));
        *pp = out;
        return S_OK;
    }
    HRESULT WINAPI GetPacketDescriptionData(ULONG, float *sx, float *sy, ULONG *pc, void **pp) override
    {
        if (sx && !tt_mem_writable(sx, sizeof(float))) return E_POINTER;
        if (sy && !tt_mem_writable(sy, sizeof(float))) return E_POINTER;
        if (pc && !tt_mem_writable(pc, sizeof(ULONG))) return E_POINTER;
        if (pp && !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        if (sx) *sx = 1.0f;
        if (sy) *sy = 1.0f;
        if (pc) *pc = 0;
        if (pp) *pp = nullptr;
        return S_OK;
    }
};

/* ================================================================== 11. msident (UserIdentityManager) */

struct IUserIdentity_ : IUnknown {
    virtual HRESULT WINAPI GetCookie(GUID *puidCookie) = 0;
    virtual HRESULT WINAPI GetName(WCHAR *pszName, ULONG ulBuffSize) = 0;
    virtual HRESULT WINAPI OpenIdentityRegKey(DWORD dwDesiredAccess, HANDLE *phKey) = 0;
    virtual HRESULT WINAPI GetIdentityFolder(DWORD dwFlags, WCHAR *pszPath, ULONG ulBuffSize) = 0;
};

struct IEnumUserIdentity_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IUnknown **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumUserIdentity_ **ppenum) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *pnCount) = 0;
};

struct IUserIdentityManager_ : IUnknown {
    virtual HRESULT WINAPI EnumIdentities(IEnumUserIdentity_ **ppEnumUser) = 0;
    virtual HRESULT WINAPI ManageIdentities(HANDLE hwndParent, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Logon(HANDLE hwndParent, DWORD dwFlags, IUserIdentity_ **ppIdentity) = 0;
    virtual HRESULT WINAPI Logoff(HANDLE hwndParent) = 0;
    virtual HRESULT WINAPI GetIdentityByCookie(GUID *uidCookie, IUserIdentity_ **ppIdentity) = 0;
};

TT_GUID(kDefaultIdentityCookie_, 0x00000001, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);

class UserIdentityObj final : public tt::Com<UserIdentityObj, IUserIdentity_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IUserIdentity_) {
            AddRef(); *out = static_cast<IUserIdentity_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetCookie(GUID *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(GUID))) return E_INVALIDARG;
        *p = kDefaultIdentityCookie_;
        return S_OK;
    }
    HRESULT WINAPI GetName(WCHAR *pszName, ULONG ulBuffSize) override
    {
        return write_wstr_buf(u"Main Identity", pszName, ulBuffSize, E_INVALIDARG);
    }
    HRESULT WINAPI OpenIdentityRegKey(DWORD dwDesiredAccess, HANDLE *phKey) override
    {
        if (!phKey || !tt_mem_writable(phKey, sizeof(HANDLE))) return E_INVALIDARG;
        *phKey = nullptr;
        using reg_create_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
        auto pCreate = lookup_fn<reg_create_t>("advapi32", "RegCreateKeyExW");
        if (!pCreate) return E_FAIL;
        HANDLE hk = nullptr;
        DWORD sam = dwDesiredAccess ? dwDesiredAccess : 0x20019u /* KEY_READ */;
        static const char16_t kPath[] = u"Identities\\{00000001-1D1B-11D2-B21A-00C04FA357FA}";
        LONG rc = pCreate((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */, reinterpret_cast<const WCHAR *>(kPath), 0, nullptr, 0, sam, nullptr, &hk, nullptr);
        if (rc != 0) return (HRESULT)(0x80070000u | (rc & 0xFFFFu));
        *phKey = hk;
        return S_OK;
    }
    HRESULT WINAPI GetIdentityFolder(DWORD, WCHAR *pszPath, ULONG ulBuffSize) override
    {
        return write_wstr_buf(u"C:\\Users\\Default\\AppData\\Local\\Identities", pszPath, ulBuffSize, E_INVALIDARG);
    }
};

class EnumUserIdentityObj final : public tt::Com<EnumUserIdentityObj, IEnumUserIdentity_> {
    ULONG pos_ = 0;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumUserIdentity_) {
            AddRef(); *out = static_cast<IEnumUserIdentity_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG celt, IUnknown **rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt == 0) { if (pceltFetched) *pceltFetched = 0; return S_OK; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(IUnknown *), &bytes)) return E_INVALIDARG;
        if (!rgelt || !tt_mem_writable(rgelt, bytes)) return E_POINTER;
        if (__atomic_exchange_n(&pos_, 1u, __ATOMIC_ACQ_REL) >= 1) {
            if (pceltFetched) *pceltFetched = 0;
            return S_FALSE;
        }
        auto *id = new (std::nothrow) UserIdentityObj();
        if (!id) {
            __atomic_store_n(&pos_, 0u, __ATOMIC_RELEASE);
            return E_OUTOFMEMORY;
        }
        rgelt[0] = id;
        if (pceltFetched) *pceltFetched = 1;
        return (celt == 1) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        ULONG cur = __atomic_load_n(&pos_, __ATOMIC_ACQUIRE);
        ULONG avail = (cur < 1u) ? (1u - cur) : 0u;
        if (celt > avail) { __atomic_store_n(&pos_, 1u, __ATOMIC_RELEASE); return S_FALSE; }
        __atomic_store_n(&pos_, cur + celt, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI Reset() override { __atomic_store_n(&pos_, 0u, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI Clone(IEnumUserIdentity_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumUserIdentity_ *))) return E_POINTER;
        auto *c = new (std::nothrow) EnumUserIdentityObj();
        if (!c) { *pp = nullptr; return E_OUTOFMEMORY; }
        c->pos_ = __atomic_load_n(&pos_, __ATOMIC_ACQUIRE);
        *pp = c;
        return S_OK;
    }
    HRESULT WINAPI GetCount(ULONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(ULONG))) return E_POINTER;
        *p = 1; return S_OK;
    }
};

class UserIdentityManagerObj final : public tt::Com<UserIdentityManagerObj, IUserIdentityManager_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IUserIdentityManager_) {
            AddRef(); *out = static_cast<IUserIdentityManager_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI EnumIdentities(IEnumUserIdentity_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumUserIdentity_ *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) EnumUserIdentityObj();
        if (!e) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = e;
        return S_OK;
    }
    HRESULT WINAPI ManageIdentities(HANDLE, DWORD) override { return S_OK; }
    HRESULT WINAPI Logon(HANDLE, DWORD, IUserIdentity_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IUserIdentity_ *))) return E_INVALIDARG;
        auto *id = new (std::nothrow) UserIdentityObj();
        if (!id) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = id;
        return S_OK;
    }
    HRESULT WINAPI Logoff(HANDLE) override { return S_OK; }
    HRESULT WINAPI GetIdentityByCookie(GUID *uidCookie, IUserIdentity_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IUserIdentity_ *))) return E_INVALIDARG;
        *pp = nullptr;
        if (!uidCookie || !tt_mem_readable(uidCookie, sizeof(GUID))) return E_INVALIDARG;
        if (!(*uidCookie == kDefaultIdentityCookie_)) return E_IDENTITY_NOT_FOUND_;
        auto *id = new (std::nothrow) UserIdentityObj();
        if (!id) return E_OUTOFMEMORY;
        *pp = id;
        return S_OK;
    }
};

/* ================================================================== 12. dsuiext (DisplaySpecifier) */

struct IDsDisplaySpecifier_ : IUnknown {
    virtual HRESULT WINAPI SetServer(const WCHAR *server, const WCHAR *user, const WCHAR *password, DWORD flags) = 0;
    virtual HRESULT WINAPI SetLanguageID(WORD lang) = 0;
    virtual HRESULT WINAPI GetDisplaySpecifier(const WCHAR *object, const GUID &iid, void **obj) = 0;
    virtual HRESULT WINAPI GetIconLocation(const WCHAR *object, DWORD flags, WCHAR *buffer, INT size, INT *id) = 0;
    virtual HANDLE  WINAPI GetIcon(const WCHAR *object, DWORD flags, INT cx, INT cy) = 0;
    virtual HRESULT WINAPI GetFriendlyClassName(const WCHAR *object, WCHAR *buffer, INT size) = 0;
    virtual HRESULT WINAPI GetFriendlyAttributeName(const WCHAR *object, const WCHAR *name, WCHAR *buffer, UINT size) = 0;
    virtual BOOL    WINAPI IsClassContainer(const WCHAR *object, const WCHAR *path, DWORD flags) = 0;
    virtual HRESULT WINAPI GetClassCreationInfo(const WCHAR *object, void **info) = 0;
    virtual HRESULT WINAPI EnumClassAttributes(const WCHAR *object, void *cb, LPARAM param) = 0;
    virtual DWORD   WINAPI GetAttributeADsType(const WCHAR *name) = 0;
};

static std::u16string dsuiext_friendly_class_name(const std::u16string &cls)
{
    static constexpr struct { const char *key; const char16_t *friendly; } kMap[] = {
        { "user",               u"User" },
        { "computer",           u"Computer" },
        { "group",              u"Group" },
        { "contact",            u"Contact" },
        { "organizationalUnit", u"Organizational Unit" },
        { "container",          u"Container" },
        { "domainDNS",          u"Domain" },
        { "domain",             u"Domain" },
        { "printQueue",         u"Printer" },
        { "volume",             u"Shared Folder" },
        { "site",               u"Site" },
        { "subnet",             u"Subnet" },
        { "inetOrgPerson",      u"InetOrgPerson" },
        { "builtinDomain",      u"Builtin" },
        { "nTDSDSA",            u"NTDS Settings" },
    };
    for (const auto &e : kMap) {
        if (ascii_ieq_cstr(cls, e.key)) return std::u16string(e.friendly);
    }
    return cls;
}

static HANDLE dsuiext_load_icon(const std::u16string &cls, DWORD flags, INT cx, INT cy)
{
    typedef HANDLE (WINAPI *load_img_t)(HINSTANCE, const WCHAR *, UINT, INT, INT, UINT);
    typedef HANDLE (WINAPI *copy_img_t)(HANDLE, UINT, INT, INT, UINT);
    static void *s_li = nullptr, *s_ci = nullptr;
    auto li = (load_img_t)tt_cached_builtin(&s_li, "user32", "LoadImageW");
    auto ci = (copy_img_t)tt_cached_builtin(&s_ci, "user32", "CopyImage");
    if (!li) return nullptr;
    const bool is_container = (flags & 0x20u /* DSGIF_DEFAULTISCONTAINER */) != 0 ||
        ascii_ieq_cstr(cls, "container") || ascii_ieq_cstr(cls, "organizationalUnit") ||
        ascii_ieq_cstr(cls, "domainDNS") || ascii_ieq_cstr(cls, "domain");
    const uintptr_t oem_id = is_container ? 32516u /* OIC_INFORMATION */ : 32512u /* OIC_SAMPLE */;
    UINT lr_flags = 0x8000u /* LR_SHARED */;
    if (cx == 0 && cy == 0) lr_flags |= 0x0040u /* LR_DEFAULTSIZE */;
    HANDLE shared = li(nullptr, reinterpret_cast<const WCHAR *>(oem_id), 1u /* IMAGE_ICON */, cx, cy, lr_flags);
    if (!shared) return nullptr;
    /* Caller owns returned HICON and frees it with DestroyIcon(). */
    if (ci) {
        HANDLE owned = ci(shared, 1u /* IMAGE_ICON */, cx, cy, 0u);
        if (owned) return owned;
    }
    return shared;
}

class DisplaySpecifierObj final : public tt::Com<DisplaySpecifierObj, IDsDisplaySpecifier_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string server_;
    WORD lang_ = 0x0409;
public:
    ~DisplaySpecifierObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDsDisplaySpecifier_) {
            AddRef(); *out = static_cast<IDsDisplaySpecifier_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetServer(const WCHAR *server, const WCHAR *user, const WCHAR *pass, DWORD) override
    {
        std::u16string s, u, p;
        if (!safe_read_wstr(server, &s, true) || !safe_read_wstr(user, &u, true) || !safe_read_wstr(pass, &p, true))
            return E_INVALIDARG;
        pthread_mutex_lock(&mu_); server_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetLanguageID(WORD lang) override { pthread_mutex_lock(&mu_); lang_ = lang; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetDisplaySpecifier(const WCHAR *obj, const GUID &iid, void **out) override
    {
        std::u16string s;
        if (!safe_read_wstr(obj, &s, false)) return E_INVALIDARG;
        if (!tt_mem_readable(tt_refiid_ptr(iid), sizeof(GUID)) || !out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        return E_FAIL;
    }
    HRESULT WINAPI GetIconLocation(const WCHAR *obj, DWORD, WCHAR *buf, INT size, INT *id) override
    {
        std::u16string s; if (!safe_read_wstr(obj, &s, false)) return E_INVALIDARG;
        if (size <= 0 || !buf) return E_INVALIDARG;
        if (id && !tt_mem_writable(id, sizeof(INT))) return E_POINTER;
        if (id) *id = 0;
        return write_wstr_buf(u"dsuiext.dll", buf, (DWORD)size, E_INVALIDARG);
    }
    HANDLE WINAPI GetIcon(const WCHAR *obj, DWORD flags, INT cx, INT cy) override
    {
        std::u16string s;
        if (!safe_read_wstr(obj, &s, false) || s.empty() || cx < 0 || cy < 0) return nullptr;
        return dsuiext_load_icon(s, flags, cx, cy);
    }
    HRESULT WINAPI GetFriendlyClassName(const WCHAR *obj, WCHAR *buf, INT size) override
    {
        std::u16string s; if (!safe_read_wstr(obj, &s, false) || s.empty() || size <= 0) return E_INVALIDARG;
        return write_wstr_buf(dsuiext_friendly_class_name(s), buf, (DWORD)size, E_INVALIDARG);
    }
    HRESULT WINAPI GetFriendlyAttributeName(const WCHAR *obj, const WCHAR *name, WCHAR *buf, UINT size) override
    {
        std::u16string o, n;
        if (!safe_read_wstr(obj, &o, false) || !safe_read_wstr(name, &n, false) || size == 0) return E_INVALIDARG;
        return write_wstr_buf(n, buf, size, E_INVALIDARG);
    }
    BOOL WINAPI IsClassContainer(const WCHAR *obj, const WCHAR *, DWORD) override
    {
        std::u16string s;
        if (!safe_read_wstr(obj, &s, false)) return FALSE;
        return (ascii_ieq_cstr(s, "container") || ascii_ieq_cstr(s, "organizationalUnit") || ascii_ieq_cstr(s, "domainDNS")) ? TRUE : FALSE;
    }
    HRESULT WINAPI GetClassCreationInfo(const WCHAR *obj, void **info) override
    {
        std::u16string s; if (!safe_read_wstr(obj, &s, false)) return E_INVALIDARG;
        if (!info || !tt_mem_writable(info, sizeof(void *))) return E_POINTER;
        *info = nullptr;
        return E_FAIL;
    }
    HRESULT WINAPI EnumClassAttributes(const WCHAR *obj, void *, LPARAM) override
    {
        std::u16string s; if (!safe_read_wstr(obj, &s, false)) return E_INVALIDARG;
        return S_OK;
    }
    DWORD WINAPI GetAttributeADsType(const WCHAR *) override { return 0; /* ADSTYPE_INVALID */ }
};

/* ================================================================== 13. mmcndmgr (MMCVersionInfo) */

struct IMMCVersionInfo_ : IUnknown {
    virtual HRESULT WINAPI GetMMCVersion(LONG *pVersionMajor, LONG *pVersionMinor) = 0;
};

class MMCVersionInfoObj final : public tt::Com<MMCVersionInfoObj, IMMCVersionInfo_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IMMCVersionInfo_) {
            AddRef(); *out = static_cast<IMMCVersionInfo_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetMMCVersion(LONG *maj, LONG *min) override
    {
        if (!maj || !tt_mem_writable(maj, sizeof(LONG)) || !min || !tt_mem_writable(min, sizeof(LONG)))
            return E_POINTER;
        *maj = 3;
        *min = 0;
        return S_OK;
    }
};

/* ================================================================== 14. sapi (12) & msttsengine (1) */

struct SPAUDIOSTATUS_ {
    LONG cbFreeBuffSpace;
    ULONG cbNonBlockingIO;
    DWORD State;
    alignas(8) ULONGLONG CurSeekPos;
    alignas(8) ULONGLONG CurDevicePos;
    DWORD dwAudioLevel;
    DWORD dwReserved2;
};
static_assert(sizeof(SPAUDIOSTATUS_) == 40, "SPAUDIOSTATUS ABI size");

struct SPAUDIOBUFFERINFO_ {
    ULONG ulMsMinNotification;
    ULONG ulMsBufferSize;
    ULONG ulMsEventBias;
};

struct SPEVENTSOURCEINFO_ {
    alignas(8) ULONGLONG ullEventInterest;
    alignas(8) ULONGLONG ullQueuedInterest;
    ULONG ulCount;
};
static_assert(sizeof(SPEVENTSOURCEINFO_) == 24, "SPEVENTSOURCEINFO ABI size");

struct SPVOICESTATUS_ {
    ULONG ulCurrentStream;
    ULONG ulLastStreamQueued;
    HRESULT hrLastResult;
    DWORD dwRunningState;
    ULONG ulInputWordPos;
    ULONG ulInputWordLen;
    ULONG ulInputSentPos;
    ULONG ulInputSentLen;
    LONG lBookmarkId;
    USHORT PhonemeId;
    DWORD VisemeId;
    DWORD dwReserved1;
    DWORD dwReserved2;
};

struct SPRECOGNIZERSTATUS_ {
    SPAUDIOSTATUS_ AudioStatus;
    alignas(8) ULONGLONG ullRecognitionStreamPos;
    ULONG ulStreamNumber;
    ULONG ulNumActive;
    GUID clsidEngine;
    ULONG cLangIDs;
    WORD aLangID[20];
    alignas(8) ULONGLONG ullRecognitionStreamTime;
};
static_assert(sizeof(SPRECOGNIZERSTATUS_) == 128, "SPRECOGNIZERSTATUS ABI size");

struct ISpDataKey_ : IUnknown {
    virtual HRESULT WINAPI SetData(const WCHAR *pszValueName, ULONG cbData, const BYTE *pData) = 0;
    virtual HRESULT WINAPI GetData(const WCHAR *pszValueName, ULONG *pcbData, BYTE *pData) = 0;
    virtual HRESULT WINAPI SetStringValue(const WCHAR *pszValueName, const WCHAR *pszValue) = 0;
    virtual HRESULT WINAPI GetStringValue(const WCHAR *pszValueName, WCHAR **ppszValue) = 0;
    virtual HRESULT WINAPI SetDWORD(const WCHAR *pszValueName, DWORD dwValue) = 0;
    virtual HRESULT WINAPI GetDWORD(const WCHAR *pszValueName, DWORD *pdwValue) = 0;
    virtual HRESULT WINAPI OpenKey(const WCHAR *pszSubKeyName, ISpDataKey_ **ppSubKey) = 0;
    virtual HRESULT WINAPI CreateKey(const WCHAR *pszSubKey, ISpDataKey_ **ppSubKey) = 0;
    virtual HRESULT WINAPI DeleteKey(const WCHAR *pszSubKey) = 0;
    virtual HRESULT WINAPI DeleteValue(const WCHAR *pszValueName) = 0;
    virtual HRESULT WINAPI EnumKeys(ULONG Index, WCHAR **ppszSubKeyName) = 0;
    virtual HRESULT WINAPI EnumValues(ULONG Index, WCHAR **ppszValueName) = 0;
};

struct ISpRegDataKey_ : ISpDataKey_ {
    virtual HRESULT WINAPI SetKey(HANDLE hkey, BOOL fReadOnly) = 0;
};

struct IEnumSpObjectTokens_;
struct ISpObjectTokenCategory_;

struct ISpObjectToken_ : ISpDataKey_ {
    virtual HRESULT WINAPI SetId(const WCHAR *pszCategoryId, const WCHAR *pszTokenId, BOOL fCreateIfNotExist) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **ppszCoMemTokenId) = 0;
    virtual HRESULT WINAPI GetCategory(ISpObjectTokenCategory_ **ppTokenCategory) = 0;
    virtual HRESULT WINAPI CreateInstance(IUnknown *pUnkOuter, DWORD dwClsContext, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI GetStorageFileName(const GUID &clsidCaller, const WCHAR *pszValueName,
                                              const WCHAR *pszFileNameSpecifier, ULONG nFolder, WCHAR **ppszFilePath) = 0;
    virtual HRESULT WINAPI RemoveStorageFileName(const GUID &clsidCaller, const WCHAR *pszKeyName, BOOL fDeleteFile) = 0;
    virtual HRESULT WINAPI Remove(const GUID *pclsidCaller) = 0;
    virtual HRESULT WINAPI IsUISupported(const WCHAR *pszTypeOfUI, void *pvExtraData, ULONG cbExtraData,
                                         IUnknown *punkObject, BOOL *pfSupported) = 0;
    virtual HRESULT WINAPI DisplayUI(HANDLE hwndParent, const WCHAR *pszTitle, const WCHAR *pszTypeOfUI,
                                     void *pvExtraData, ULONG cbExtraData, IUnknown *punkObject) = 0;
    virtual HRESULT WINAPI MatchesAttributes(const WCHAR *pszAttributes, BOOL *pfMatches) = 0;
};

struct ISpObjectTokenCategory_ : ISpDataKey_ {
    virtual HRESULT WINAPI SetId(const WCHAR *pszCategoryId, BOOL fCreateIfNotExist) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **ppszCoMemCategoryId) = 0;
    virtual HRESULT WINAPI GetDataKey(DWORD spdkl, ISpDataKey_ **ppDataKey) = 0;
    virtual HRESULT WINAPI EnumTokens(const WCHAR *pszReqAttribs, const WCHAR *pszOptAttribs,
                                      IEnumSpObjectTokens_ **ppEnum) = 0;
    virtual HRESULT WINAPI SetDefaultTokenId(const WCHAR *pszTokenId) = 0;
    virtual HRESULT WINAPI GetDefaultTokenId(WCHAR **ppszCoMemTokenId) = 0;
};

struct IEnumSpObjectTokens_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, ISpObjectToken_ **pelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSpObjectTokens_ **ppEnum) = 0;
    virtual HRESULT WINAPI Item(ULONG Index, ISpObjectToken_ **ppToken) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *pCount) = 0;
};

struct ISpObjectTokenEnumBuilder_ : IEnumSpObjectTokens_ {
    virtual HRESULT WINAPI SetAttribs(const WCHAR *pszReqAttribs, const WCHAR *pszOptAttribs) = 0;
    virtual HRESULT WINAPI AddTokens(ULONG cTokens, ISpObjectToken_ **pToken) = 0;
    virtual HRESULT WINAPI AddTokensFromDataKey(ISpDataKey_ *pDataKey, const WCHAR *pszSubKey, const WCHAR *pszCategoryId) = 0;
    virtual HRESULT WINAPI AddTokensFromTokenEnum(IEnumSpObjectTokens_ *pTokenEnum) = 0;
    virtual HRESULT WINAPI Sort(const WCHAR *pszTokenIdToListFirst) = 0;
};

struct ISpObjectWithToken_ : IUnknown {
    virtual HRESULT WINAPI SetObjectToken(ISpObjectToken_ *token) = 0;
    virtual HRESULT WINAPI GetObjectToken(ISpObjectToken_ **token) = 0;
};

struct ISpResourceManager_ : IServiceProvider_ {
    virtual HRESULT WINAPI SetObject(const GUID &guidServiceId, IUnknown *pUnkObject) = 0;
    virtual HRESULT WINAPI GetObject(const GUID &guidServiceId, const GUID &ObjectCLSID, const GUID &ObjectIID,
                                     BOOL fReleaseWhenLastExternalRefReleased, void **ppObject) = 0;
};

struct ISpStreamFormat_ : IStream_ {
    virtual HRESULT WINAPI GetFormat(GUID *format, WAVEFORMATEX_ **wave) = 0;
};

struct ISpStream_ : ISpStreamFormat_ {
    virtual HRESULT WINAPI SetBaseStream(IStream_ *stream, const GUID &format, const WAVEFORMATEX_ *wave) = 0;
    virtual HRESULT WINAPI GetBaseStream(IStream_ **stream) = 0;
    virtual HRESULT WINAPI BindToFile(const WCHAR *filename, DWORD mode, const GUID *format,
                                      const WAVEFORMATEX_ *wave, ULONGLONG interest) = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct ISpAudio_ : ISpStreamFormat_ {
    virtual HRESULT WINAPI SetState(DWORD state, ULONGLONG reserved) = 0;
    virtual HRESULT WINAPI SetFormat(const GUID &guid, const WAVEFORMATEX_ *wave) = 0;
    virtual HRESULT WINAPI GetStatus(SPAUDIOSTATUS_ *status) = 0;
    virtual HRESULT WINAPI SetBufferInfo(const SPAUDIOBUFFERINFO_ *buffer) = 0;
    virtual HRESULT WINAPI GetBufferInfo(SPAUDIOBUFFERINFO_ *buffer) = 0;
    virtual HRESULT WINAPI GetDefaultFormat(GUID *guid, WAVEFORMATEX_ **wave) = 0;
    virtual HANDLE  WINAPI EventHandle() = 0;
    virtual HRESULT WINAPI GetVolumeLevel(ULONG *level) = 0;
    virtual HRESULT WINAPI SetVolumeLevel(ULONG level) = 0;
    virtual HRESULT WINAPI GetBufferNotifySize(ULONG *size) = 0;
    virtual HRESULT WINAPI SetBufferNotifySize(ULONG size) = 0;
};

struct ISpMMSysAudio_ : ISpAudio_ {
    virtual HRESULT WINAPI GetDeviceId(UINT *id) = 0;
    virtual HRESULT WINAPI SetDeviceId(UINT id) = 0;
    virtual HRESULT WINAPI GetMMHandle(void **handle) = 0;
    virtual HRESULT WINAPI GetLineId(UINT *id) = 0;
    virtual HRESULT WINAPI SetLineId(UINT id) = 0;
};

struct ISpNotifySource_ : IUnknown {
    virtual HRESULT WINAPI SetNotifySink(IUnknown *sink) = 0;
    virtual HRESULT WINAPI SetNotifyWindowMessage(HANDLE hwnd, UINT msg, WPARAM wparam, LPARAM lparam) = 0;
    virtual HRESULT WINAPI SetNotifyCallbackFunction(void *callback, WPARAM wparam, LPARAM lparam) = 0;
    virtual HRESULT WINAPI SetNotifyCallbackInterface(IUnknown *callback, WPARAM wparam, LPARAM lparam) = 0;
    virtual HRESULT WINAPI SetNotifyWin32Event() = 0;
    virtual HRESULT WINAPI WaitForNotifyEvent(DWORD milliseconds) = 0;
    virtual HANDLE  WINAPI GetNotifyEventHandle() = 0;
};

struct ISpEventSource_ : ISpNotifySource_ {
    virtual HRESULT WINAPI SetInterest(ULONGLONG event, ULONGLONG queued) = 0;
    virtual HRESULT WINAPI GetEvents(ULONG count, void *array, ULONG *fetched) = 0;
    virtual HRESULT WINAPI GetInfo(SPEVENTSOURCEINFO_ *info) = 0;
};

struct ISpEventSink_ : IUnknown {
    virtual HRESULT WINAPI AddEvents(const void *events, ULONG count) = 0;
    virtual HRESULT WINAPI GetEventInterest(ULONGLONG *interest) = 0;
};

struct ISpVoice_ : ISpEventSource_ {
    virtual HRESULT WINAPI SetOutput(IUnknown *unk, BOOL changes) = 0;
    virtual HRESULT WINAPI GetOutputObjectToken(ISpObjectToken_ **token) = 0;
    virtual HRESULT WINAPI GetOutputStream(ISpStreamFormat_ **stream) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI SetVoice(ISpObjectToken_ *token) = 0;
    virtual HRESULT WINAPI GetVoice(ISpObjectToken_ **token) = 0;
    virtual HRESULT WINAPI Speak(const WCHAR *pwcs, DWORD flags, ULONG *number) = 0;
    virtual HRESULT WINAPI SpeakStream(IStream_ *stream, DWORD flags, ULONG *number) = 0;
    virtual HRESULT WINAPI GetStatus(SPVOICESTATUS_ *status, WCHAR **bookmark) = 0;
    virtual HRESULT WINAPI Skip(const WCHAR *type, LONG items, ULONG *skipped) = 0;
    virtual HRESULT WINAPI SetPriority(DWORD priority) = 0;
    virtual HRESULT WINAPI GetPriority(DWORD *priority) = 0;
    virtual HRESULT WINAPI SetAlertBoundary(DWORD boundary) = 0;
    virtual HRESULT WINAPI GetAlertBoundary(DWORD *boundary) = 0;
    virtual HRESULT WINAPI SetRate(LONG adjust) = 0;
    virtual HRESULT WINAPI GetRate(LONG *adjust) = 0;
    virtual HRESULT WINAPI SetVolume(USHORT volume) = 0;
    virtual HRESULT WINAPI GetVolume(USHORT *volume) = 0;
    virtual HRESULT WINAPI WaitUntilDone(ULONG timeout) = 0;
    virtual HRESULT WINAPI SetSyncSpeakTimeout(ULONG timeout) = 0;
    virtual HRESULT WINAPI GetSyncSpeakTimeout(ULONG *timeout) = 0;
    virtual HANDLE  WINAPI SpeakCompleteEvent() = 0;
    virtual HRESULT WINAPI IsUISupported(const WCHAR *type, void *extra, ULONG count, BOOL *supported) = 0;
    virtual HRESULT WINAPI DisplayUI(HANDLE parent, const WCHAR *title, const WCHAR *type, void *extra, ULONG count) = 0;
};

struct ISpeechBaseStream_ : IDispatch {
    virtual HRESULT WINAPI get_Format(IUnknown **format) = 0;
    virtual HRESULT WINAPI putref_Format(IUnknown *format) = 0;
    virtual HRESULT WINAPI Read(VARIANT *buffer, LONG num, LONG *read) = 0;
    virtual HRESULT WINAPI Write(VARIANT buffer, LONG *written) = 0;
    virtual HRESULT WINAPI Seek(VARIANT position, DWORD origin, VARIANT *pos) = 0;
};

struct ISpeechFileStream_ : ISpeechBaseStream_ {
    virtual HRESULT WINAPI Open(BSTR filename, DWORD mode, VARIANT_BOOL events) = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct ISpeechVoice_ : IDispatch {
    virtual HRESULT WINAPI get_Status(IUnknown **Status) = 0;
    virtual HRESULT WINAPI get_Voice(IUnknown **voice) = 0;
    virtual HRESULT WINAPI putref_Voice(IUnknown *voice) = 0;
    virtual HRESULT WINAPI get_AudioOutput(IUnknown **output) = 0;
    virtual HRESULT WINAPI putref_AudioOutput(IUnknown *output) = 0;
    virtual HRESULT WINAPI get_AudioOutputStream(ISpeechBaseStream_ **output) = 0;
    virtual HRESULT WINAPI putref_AudioOutputStream(ISpeechBaseStream_ *output) = 0;
    virtual HRESULT WINAPI get_Rate(LONG *rate) = 0;
    virtual HRESULT WINAPI put_Rate(LONG rate) = 0;
    virtual HRESULT WINAPI get_Volume(LONG *volume) = 0;
    virtual HRESULT WINAPI put_Volume(LONG volume) = 0;
    virtual HRESULT WINAPI put_AllowAudioOutputFormatChangesOnNextSet(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowAudioOutputFormatChangesOnNextSet(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI get_EventInterests(DWORD *flags) = 0;
    virtual HRESULT WINAPI put_EventInterests(DWORD flags) = 0;
    virtual HRESULT WINAPI put_Priority(DWORD vpriority) = 0;
    virtual HRESULT WINAPI get_Priority(DWORD *vpriority) = 0;
    virtual HRESULT WINAPI put_AlertBoundary(DWORD boundary) = 0;
    virtual HRESULT WINAPI get_AlertBoundary(DWORD *boundary) = 0;
    virtual HRESULT WINAPI put_SynchronousSpeakTimeout(LONG timeout) = 0;
    virtual HRESULT WINAPI get_SynchronousSpeakTimeout(LONG *timeout) = 0;
    virtual HRESULT WINAPI Speak(BSTR text, DWORD flags, LONG *number) = 0;
    virtual HRESULT WINAPI SpeakStream(ISpeechBaseStream_ *stream, DWORD flags, LONG *number) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI Skip(const BSTR type, LONG items, LONG *skipped) = 0;
    virtual HRESULT WINAPI GetVoices(BSTR required, BSTR optional, IUnknown **tokens) = 0;
    virtual HRESULT WINAPI GetAudioOutputs(BSTR required, BSTR optional, IUnknown **tokens) = 0;
    virtual HRESULT WINAPI WaitUntilDone(LONG msTimeout, VARIANT_BOOL *done) = 0;
    virtual HRESULT WINAPI SpeakCompleteEvent(LONG *handle) = 0;
    virtual HRESULT WINAPI IsUISupported(const BSTR typeui, const VARIANT *data, VARIANT_BOOL *supported) = 0;
    virtual HRESULT WINAPI DisplayUI(LONG hwnd, BSTR title, const BSTR typeui, const VARIANT *data) = 0;
};

struct ISpProperties_ : IUnknown {
    virtual HRESULT WINAPI SetPropertyNum(const WCHAR *name, LONG value) = 0;
    virtual HRESULT WINAPI GetPropertyNum(const WCHAR *name, LONG *value) = 0;
    virtual HRESULT WINAPI SetPropertyString(const WCHAR *name, const WCHAR *value) = 0;
    virtual HRESULT WINAPI GetPropertyString(const WCHAR *name, WCHAR **value) = 0;
};

struct ISpRecognizer_ : ISpProperties_ {
    virtual HRESULT WINAPI SetRecognizer(ISpObjectToken_ *recognizer) = 0;
    virtual HRESULT WINAPI GetRecognizer(ISpObjectToken_ **recognizer) = 0;
    virtual HRESULT WINAPI SetInput(IUnknown *input, BOOL changes) = 0;
    virtual HRESULT WINAPI GetInputObjectToken(ISpObjectToken_ **token) = 0;
    virtual HRESULT WINAPI GetInputStream(ISpStreamFormat_ **stream) = 0;
    virtual HRESULT WINAPI CreateRecoContext(IUnknown **cxt) = 0;
    virtual HRESULT WINAPI GetRecoProfile(ISpObjectToken_ **token) = 0;
    virtual HRESULT WINAPI SetRecoProfile(ISpObjectToken_ *token) = 0;
    virtual HRESULT WINAPI IsSharedInstance() = 0;
    virtual HRESULT WINAPI GetRecoState(DWORD *state) = 0;
    virtual HRESULT WINAPI SetRecoState(DWORD state) = 0;
    virtual HRESULT WINAPI GetStatus(SPRECOGNIZERSTATUS_ *status) = 0;
    virtual HRESULT WINAPI GetFormat(DWORD type, GUID *format, WAVEFORMATEX_ **wave) = 0;
    virtual HRESULT WINAPI IsUISupported(const WCHAR *type, void *extra, ULONG count, BOOL *supported) = 0;
    virtual HRESULT WINAPI DisplayUI(HANDLE hwnd, const WCHAR *title, const WCHAR *type, void *extra, ULONG cnt) = 0;
    virtual HRESULT WINAPI EmulateRecognition(IUnknown *phrase) = 0;
};

struct SPVPITCH_ { LONG MiddleAdj; LONG RangeAdj; };
struct SPVCONTEXT_ { const WCHAR *pCategory; const WCHAR *pBefore; const WCHAR *pAfter; };
struct SPVSTATE_ {
    DWORD eAction;
    WORD LangID;
    WORD wReserved;
    LONG EmphAdj;
    LONG RateAdj;
    ULONG Volume;
    SPVPITCH_ PitchAdj;
    ULONG SilenceMSecs;
    const WCHAR *pPhoneIds;
    DWORD ePartOfSpeech;
    SPVCONTEXT_ Context;
};
struct SPVTEXTFRAG_ {
    SPVTEXTFRAG_ *pNext;
    SPVSTATE_ State;
    const WCHAR *pTextStart;
    ULONG ulTextLen;
    ULONG ulTextSrcOffset;
};
static_assert(sizeof(SPVSTATE_) == (TT_64 ? 72 : 52), "SPVSTATE layout");
static_assert(sizeof(SPVTEXTFRAG_) == (TT_64 ? 96 : 68), "SPVTEXTFRAG layout");

struct ISpeechObjectToken_ : IDispatch {
    virtual HRESULT WINAPI get_Id(BSTR *id) = 0;
    virtual HRESULT WINAPI get_DataKey(IUnknown **key) = 0;
    virtual HRESULT WINAPI get_Category(IUnknown **cat) = 0;
    virtual HRESULT WINAPI GetDescription(LONG locale, BSTR *desc) = 0;
    virtual HRESULT WINAPI SetId(BSTR id, BSTR category, VARIANT_BOOL create) = 0;
    virtual HRESULT WINAPI GetAttribute(BSTR name, BSTR *val) = 0;
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, DWORD ctx, IUnknown **obj) = 0;
    virtual HRESULT WINAPI Remove(BSTR clsid) = 0;
    virtual HRESULT WINAPI GetStorageFileName(BSTR clsid, BSTR key, BSTR name, DWORD folder, BSTR *path) = 0;
    virtual HRESULT WINAPI RemoveStorageFileName(BSTR clsid, BSTR key, VARIANT_BOOL remove) = 0;
    virtual HRESULT WINAPI IsUISupported(const BSTR type, const VARIANT *data, IUnknown *obj, VARIANT_BOOL *sup) = 0;
    virtual HRESULT WINAPI DisplayUI(LONG hwnd, BSTR title, const BSTR type, const VARIANT *data, IUnknown *obj) = 0;
    virtual HRESULT WINAPI MatchesAttributes(BSTR attribs, VARIANT_BOOL *matches) = 0;
};

struct ISpeechObjectTokens_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Item(LONG index, ISpeechObjectToken_ **token) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenum) = 0;
};

struct ISpTTSEngineSite_ : ISpEventSink_ {
    virtual DWORD WINAPI GetActions() = 0;
    virtual HRESULT WINAPI Write(const void *pBuff, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI GetRate(LONG *pRateAdjust) = 0;
    virtual HRESULT WINAPI GetVolume(USHORT *pusVolume) = 0;
    virtual HRESULT WINAPI GetSkipInfo(DWORD *peType, LONG *plNumItems) = 0;
    virtual HRESULT WINAPI CompleteSkip(LONG lNumSkipped) = 0;
};

struct ISpTTSEngine_ : IUnknown {
    virtual HRESULT WINAPI Speak(DWORD dwSpeakFlags, const GUID &rguidFormatId, const WAVEFORMATEX_ *pWaveFormatEx,
                                 const SPVTEXTFRAG_ *pTextFragList, ISpTTSEngineSite_ *pOutputSite) = 0;
    virtual HRESULT WINAPI GetOutputFormat(const GUID *pTargetFmtId, const WAVEFORMATEX_ *pTargetWaveFormatEx,
                                           GUID *pOutputFormatId, WAVEFORMATEX_ **ppCoMemOutputWaveFormatEx) = 0;
};

class SpSimpleTypeCompObj final : public tt::Com<SpSimpleTypeCompObj, ITypeComp> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        static constexpr GUID IID_ITypeComp_ = { 0x00020403, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (*riid == IID_IUnknown || *riid == IID_ITypeComp_) {
            AddRef(); *out = static_cast<ITypeComp *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Bind(WCHAR *, ULONG, WORD, ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override
    {
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(void *))) *ppTInfo = nullptr;
        if (pDescKind && tt_mem_writable(pDescKind, sizeof(int))) *pDescKind = 0; /* DESCKIND_NONE */
        if (pBindPtr && tt_mem_writable(pBindPtr, sizeof(BINDPTR))) memset(pBindPtr, 0, sizeof(BINDPTR));
        return S_OK;
    }
    HRESULT WINAPI BindType(WCHAR *, ULONG, ITypeInfo **ppTInfo, ITypeComp **ppTComp) override
    {
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(void *))) *ppTInfo = nullptr;
        if (ppTComp && tt_mem_writable(ppTComp, sizeof(void *))) *ppTComp = nullptr;
        return S_OK;
    }
};

class SpSimpleTypeInfoObj final : public tt::Com<SpSimpleTypeInfoObj, ITypeInfo> {
    GUID guid_;
public:
    explicit SpSimpleTypeInfoObj(const GUID &g) : guid_(g) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ITypeInfo_) {
            AddRef(); *out = static_cast<ITypeInfo *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(TYPEATTR *))) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) { *pp = nullptr; return E_OUTOFMEMORY; }
        ta->guid = guid_;
        ta->typekind = 4; /* TKIND_DISPATCH */
        ta->cbAlignment = sizeof(void *);
        *pp = ta;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        auto *tc = new (std::nothrow) SpSimpleTypeCompObj();
        if (!tc) { *p = nullptr; return E_OUTOFMEMORY; }
        *p = tc; return S_OK;
    }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr; return (HRESULT)0x8002802Bu; /* TYPE_E_ELEMENTNOTFOUND */
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr; return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *pc) override
    {
        if (pc && tt_mem_writable(pc, sizeof(UINT))) *pc = 0;
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *p) override
    {
        if (p && tt_mem_writable(p, sizeof(HREFTYPE))) *p = 0;
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *p) override
    {
        if (p && tt_mem_writable(p, sizeof(INT))) *p = 0;
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT c, MEMBERID *ids) override
    {
        return default_get_ids_of_names(IID_IUnknown, names, c, ids);
    }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override
    {
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pFile) override
    {
        if (pName && !tt_mem_writable(pName, sizeof(BSTR))) return E_POINTER;
        if (pDoc && !tt_mem_writable(pDoc, sizeof(BSTR))) return E_POINTER;
        if (pHelp && !tt_mem_writable(pHelp, sizeof(DWORD))) return E_POINTER;
        if (pFile && !tt_mem_writable(pFile, sizeof(BSTR))) return E_POINTER;
        if (pName) *pName = nullptr;
        if (pDoc) *pDoc = nullptr;
        if (pHelp) *pHelp = 0;
        if (pFile) *pFile = nullptr;
        if (memid != -1 /* MEMBERID_NIL */) return (HRESULT)0x8002802Bu;
        if (pName) {
            *pName = alloc_bstr(u"ISpeechObject");
            if (!*pName) return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *pDll, BSTR *pName, WORD *pOrd) override
    {
        if (pDll && tt_mem_writable(pDll, sizeof(BSTR))) *pDll = nullptr;
        if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = nullptr;
        if (pOrd && tt_mem_writable(pOrd, sizeof(WORD))) *pOrd = 0;
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr; return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr; return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override
    {
        if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
        return (HRESULT)0x8002802Au; /* TYPE_E_WRONGTYPEKIND */
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        if (memid != -1 /* MEMBERID_NIL */) return (HRESULT)0x8002802Bu;
        *p = alloc_bstr(u"");
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **p, UINT *idx) override
    {
        if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
        if (idx && tt_mem_writable(idx, sizeof(UINT))) *idx = 0;
        return (HRESULT)0x80029C4Au; /* TYPE_E_CANTLOADLIBRARY */
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *ta) override { if (ta) tt_heap_free(ta); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *) override {}
    void WINAPI ReleaseVarDesc(VARDESC *) override {}
};

/* advapi32 registry helpers for SAPI */
static constexpr DWORD SP_KEY_READ_       = 0x20019u;
static constexpr DWORD SP_KEY_ALL_ACCESS_ = 0xF003Fu;
static constexpr DWORD SP_REG_SZ_         = 1u;
static constexpr DWORD SP_REG_EXPAND_SZ_  = 2u;
static constexpr DWORD SP_REG_BINARY_     = 3u;
static constexpr DWORD SP_REG_DWORD_      = 4u;

static LONG sp_reg_open(HANDLE hk, const WCHAR *sub, DWORD sam, HANDLE *out)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))
        tt_cached_builtin(&slot, "advapi32", "RegOpenKeyExW");
    return fn ? fn(hk, sub, 0, sam, out) : 2;
}
static LONG sp_reg_create(HANDLE hk, const WCHAR *sub, DWORD sam, HANDLE *out)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))
        tt_cached_builtin(&slot, "advapi32", "RegCreateKeyExW");
    return fn ? fn(hk, sub, 0, nullptr, 0, sam, nullptr, out, nullptr) : 5;
}
static LONG sp_reg_query(HANDLE hk, const WCHAR *val, DWORD *type, BYTE *data, DWORD *cb)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))
        tt_cached_builtin(&slot, "advapi32", "RegQueryValueExW");
    return fn ? fn(hk, val, nullptr, type, data, cb) : 2;
}
static LONG sp_reg_set(HANDLE hk, const WCHAR *val, DWORD type, const BYTE *data, DWORD cb)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))
        tt_cached_builtin(&slot, "advapi32", "RegSetValueExW");
    return fn ? fn(hk, val, 0, type, data, cb) : 5;
}
static LONG sp_reg_del_key(HANDLE hk, const WCHAR *sub)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *))
        tt_cached_builtin(&slot, "advapi32", "RegDeleteKeyW");
    return fn ? fn(hk, sub) : 2;
}
static LONG sp_reg_del_val(HANDLE hk, const WCHAR *val)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *))
        tt_cached_builtin(&slot, "advapi32", "RegDeleteValueW");
    return fn ? fn(hk, val) : 2;
}
static LONG sp_reg_enum_key(HANDLE hk, DWORD idx, WCHAR *nm, DWORD *cch)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *))
        tt_cached_builtin(&slot, "advapi32", "RegEnumKeyExW");
    return fn ? fn(hk, idx, nm, cch, nullptr, nullptr, nullptr, nullptr) : 259;
}
static LONG sp_reg_enum_val(HANDLE hk, DWORD idx, WCHAR *nm, DWORD *cch)
{
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *))
        tt_cached_builtin(&slot, "advapi32", "RegEnumValueW");
    return fn ? fn(hk, idx, nm, cch, nullptr, nullptr, nullptr, nullptr) : 259;
}
static void sp_reg_close(HANDLE hk)
{
    if (!hk) return;
    static void *slot = nullptr;
    auto fn = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&slot, "advapi32", "RegCloseKey");
    if (fn) fn(hk);
}
static HRESULT sp_reg_err_to_hr(LONG err)
{
    if (err == 0) return S_OK;
    if (err == 2 || err == 3) return SPERR_NOT_FOUND_;
    if (err == 259) return SPERR_NO_MORE_ITEMS_;
    if (err == 5) return E_ACCESSDENIED_;
    if (err == 6) return E_HANDLE_;
    return (HRESULT)(0x80070000u | ((DWORD)err & 0xFFFFu));
}
static bool sp_parse_reg_path(const std::u16string &path, HANDLE *root, std::u16string *sub)
{
    static const struct { const char *pfx; uintptr_t hk; } kRoots[] = {
        { "HKEY_CLASSES_ROOT\\",  0x80000000u },
        { "HKEY_CURRENT_USER\\",  0x80000001u },
        { "HKEY_LOCAL_MACHINE\\", 0x80000002u },
    };
    for (const auto &r : kRoots) {
        size_t len = strlen(r.pfx);
        if (path.size() > len) {
            bool eq = true;
            for (size_t i = 0; i < len; i++) {
                char16_t a = path[i];
                if (a >= 'a' && a <= 'z') a -= 32;
                if (a != (char16_t)(unsigned char)r.pfx[i]) { eq = false; break; }
            }
            if (eq) {
                *root = (HANDLE)r.hk;
                *sub = path.substr(len);
                return true;
            }
        }
    }
    return false;
}
static bool sp_is_spcat_voices(const std::u16string &s)
{
    return ascii_ieq_cstr(s, "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices");
}
static std::u16string sp_default_voice_id()
{
    return tt_utf8_to_u16("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices\\Tokens\\TitaniaVoice");
}
static bool sp_is_spcat_audioout(const std::u16string &s)
{
    return ascii_ieq_cstr(s, "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\AudioOutput");
}
static std::u16string sp_default_audioout_id()
{
    return tt_utf8_to_u16("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\AudioOutput\\Tokens\\TitaniaAudioOut");
}
static std::u16string sp_trim(const std::u16string &s);
static bool sp_parse_guid_str(const std::u16string &s, GUID *out)
{
    std::u16string t = sp_trim(s);
    return tt_guid_parse_w(t.data(), t.size(), out, TT_GUID_BRACES_OPT);
}

static std::u16string sp_trim(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}
static std::vector<std::u16string> sp_split_semi(const std::u16string &s)
{
    std::vector<std::u16string> out;
    size_t pos = 0;
    while (pos <= s.size()) {
        size_t next = s.find(u';', pos);
        std::u16string part = (next == std::u16string::npos) ? s.substr(pos) : s.substr(pos, next - pos);
        part = sp_trim(part);
        if (!part.empty()) out.push_back(std::move(part));
        if (next == std::u16string::npos) break;
        pos = next + 1;
    }
    return out;
}
static bool sp_match_one_clause(ISpDataKey_ *attrs, const std::u16string &clause)
{
    size_t neq = clause.find(u"!=");
    size_t eq  = clause.find(u'=');
    bool is_neg = (neq != std::u16string::npos && (eq == std::u16string::npos || neq < eq));
    std::u16string key, want;
    bool has_val = false;
    if (is_neg) {
        key = sp_trim(clause.substr(0, neq));
        want = sp_trim(clause.substr(neq + 2));
        has_val = true;
    } else if (eq != std::u16string::npos) {
        key = sp_trim(clause.substr(0, eq));
        want = sp_trim(clause.substr(eq + 1));
        has_val = true;
    } else {
        key = sp_trim(clause);
    }
    if (key.empty()) return true;
    WCHAR *raw = nullptr;
    HRESULT hr = SPERR_NOT_FOUND_;
    if (attrs) { tt::AppCall app; hr = attrs->GetStringValue(reinterpret_cast<const WCHAR *>(key.c_str()), &raw); }
    if (hr < 0 || !raw) {
        return is_neg;
    }
    std::u16string actual;
    safe_read_wstr(raw, &actual, true);
    tt_CoTaskMemFree(raw);
    if (!has_val) return true;
    auto vals = sp_split_semi(actual);
    bool found = false;
    if (vals.empty() && want.empty()) found = true;
    for (const auto &v : vals) {
        if (ascii_ieq(v, want)) { found = true; break; }
    }
    return is_neg ? !found : found;
}
static bool sp_token_matches_attribs(ISpObjectToken_ *tok, const std::u16string &attribs)
{
    auto clauses = sp_split_semi(attribs);
    if (clauses.empty()) return true;
    ISpDataKey_ *attrs = nullptr;
    static const WCHAR kAttrs[] = { 'A','t','t','r','i','b','u','t','e','s',0 };
    if (tt_probe_com_slots(tok, {9})) {
        HRESULT ohr;
        { tt::AppCall app; ohr = tok->OpenKey(kAttrs, &attrs); }
        if (ohr < 0) attrs = nullptr;
        else if (attrs && !tt_probe_com_slots(attrs, {6})) {
            tt::com_release_safe(attrs);
            attrs = nullptr;
        }
    }
    tt::UnwindUndo attrs_undo(attrs, [](void *p) { if (p) tt::com_release_safe(static_cast<ISpDataKey_ *>(p)); });
    bool ok = true;
    for (const auto &c : clauses) {
        if (!sp_match_one_clause(attrs, c)) { ok = false; break; }
    }
    attrs_undo.end();
    tt::com_release_safe(attrs);
    return ok;
}
static std::vector<uint8_t> sp_token_opt_score(ISpObjectToken_ *tok, const std::vector<std::u16string> &clauses)
{
    std::vector<uint8_t> score(clauses.size(), 0);
    if (clauses.empty()) return score;
    ISpDataKey_ *attrs = nullptr;
    static const WCHAR kAttrs[] = { 'A','t','t','r','i','b','u','t','e','s',0 };
    if (tt_probe_com_slots(tok, {9})) {
        HRESULT ohr;
        { tt::AppCall app; ohr = tok->OpenKey(kAttrs, &attrs); }
        if (ohr < 0) attrs = nullptr;
        else if (attrs && !tt_probe_com_slots(attrs, {6})) {
            tt::com_release_safe(attrs);
            attrs = nullptr;
        }
    }
    tt::UnwindUndo attrs_undo(attrs, [](void *p) { if (p) tt::com_release_safe(static_cast<ISpDataKey_ *>(p)); });
    for (size_t i = 0; i < clauses.size(); i++) {
        score[i] = sp_match_one_clause(attrs, clauses[i]) ? 1 : 0;
    }
    attrs_undo.end();
    tt::com_release_safe(attrs);
    return score;
}

/* Shared in-memory SpDataKey node (used only for synthetic fallback voices) */
struct SpDataKeyNode {
    struct Val {
        std::u16string name;
        DWORD kind = 0; /* 0=bin, 1=str, 2=dword */
        std::vector<uint8_t> bin;
        std::u16string str;
        DWORD dw = 0;
    };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Val> vals;
    std::vector<std::pair<std::u16string, std::shared_ptr<SpDataKeyNode>>> subs;
    ~SpDataKeyNode() { pthread_mutex_destroy(&mu); }
};

static std::shared_ptr<SpDataKeyNode> sp_make_synthetic_voice_node()
{
    auto root = std::make_shared<SpDataKeyNode>();
    SpDataKeyNode::Val defv; defv.name = u""; defv.kind = 1; defv.str = u"Titania Voice";
    root->vals.push_back(std::move(defv));
    SpDataKeyNode::Val clsid; clsid.name = u"CLSID"; clsid.kind = 1;
    clsid.str = u"{A74D7C8E-4CC5-4F2F-A6EB-804DEE18500E}";
    root->vals.push_back(std::move(clsid));
    auto attrs = std::make_shared<SpDataKeyNode>();
    SpDataKeyNode::Val a1; a1.name = u"Language"; a1.kind = 1; a1.str = u"409";
    SpDataKeyNode::Val a2; a2.name = u"Vendor"; a2.kind = 1; a2.str = u"Titania";
    SpDataKeyNode::Val a3; a3.name = u"Name"; a3.kind = 1; a3.str = u"TitaniaVoice";
    attrs->vals.push_back(std::move(a1));
    attrs->vals.push_back(std::move(a2));
    attrs->vals.push_back(std::move(a3));
    root->subs.emplace_back(u"Attributes", std::move(attrs));
    return root;
}

class SpDataKeyObj final : public tt::Com<SpDataKeyObj, ISpRegDataKey_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE hkey_ = nullptr;
    bool read_only_ = false;
    std::shared_ptr<SpDataKeyNode> node_;
    P4NullDispatchTearOff<SpDataKeyObj> disp_{ this };

    bool get_backing(HANDLE *hk, bool *ro, std::shared_ptr<SpDataKeyNode> *nd)
    {
        pthread_mutex_lock(&mu_);
        *hk = hkey_;
        *ro = read_only_;
        *nd = node_;
        pthread_mutex_unlock(&mu_);
        return (*hk != nullptr) || (*nd != nullptr);
    }
public:
    SpDataKeyObj() = default;
    SpDataKeyObj(HANDLE hk, bool ro) : hkey_(hk), read_only_(ro) {}
    explicit SpDataKeyObj(std::shared_ptr<SpDataKeyNode> n) : node_(std::move(n)) {}
    ~SpDataKeyObj()
    {
        if (hkey_) sp_reg_close(hkey_);
        pthread_mutex_destroy(&mu_);
    }

    void reset_key(HANDLE hk, bool ro, std::shared_ptr<SpDataKeyNode> nd = nullptr)
    {
        HANDLE old = nullptr;
        pthread_mutex_lock(&mu_);
        old = hkey_;
        hkey_ = hk;
        read_only_ = ro;
        node_ = std::move(nd);
        pthread_mutex_unlock(&mu_);
        if (old) sp_reg_close(old);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpDataKey_ || *riid == IID_ISpRegDataKey_) {
            AddRef(); *out = static_cast<ISpRegDataKey_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<IDispatch *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpRegDataKey_ *>(this), *riid, out);
    }
    HRESULT WINAPI SetData(const WCHAR *nm, ULONG cb, const BYTE *p) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        if (cb > kMaxStreamBytes) return E_OUTOFMEMORY;
        if (cb > 0 && (!p || !tt_mem_readable(p, cb))) return E_INVALIDARG;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            return sp_reg_err_to_hr(sp_reg_set(hk, vn, SP_REG_BINARY_, p, cb));
        }
        std::vector<uint8_t> data;
        if (cb > 0) data.assign(p, p + cb);
        pthread_mutex_lock(&nd->mu);
        for (auto &v : nd->vals) {
            if (ascii_ieq(v.name, k)) { v.kind = 0; v.bin = std::move(data); pthread_mutex_unlock(&nd->mu); return S_OK; }
        }
        SpDataKeyNode::Val nv; nv.name = std::move(k); nv.kind = 0; nv.bin = std::move(data);
        nd->vals.push_back(std::move(nv));
        pthread_mutex_unlock(&nd->mu);
        return S_OK;
    }
    HRESULT WINAPI GetData(const WCHAR *nm, ULONG *pcb, BYTE *p) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        if (!pcb || !tt_mem_writable(pcb, sizeof(ULONG))) return E_POINTER;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            DWORD type = 0, cb = p ? *pcb : 0;
            if (p && cb > 0 && !tt_mem_writable(p, cb)) return E_POINTER;
            LONG err = sp_reg_query(hk, vn, &type, p, &cb);
            if (err != 0) {
                if (err == 234) *pcb = cb;
                return sp_reg_err_to_hr(err);
            }
            if (type != SP_REG_BINARY_) return SPERR_NOT_FOUND_;
            *pcb = cb;
            return S_OK;
        }
        std::vector<uint8_t> snap;
        bool found = false;
        pthread_mutex_lock(&nd->mu);
        for (const auto &v : nd->vals) {
            if (ascii_ieq(v.name, k) && v.kind == 0) { snap = v.bin; found = true; break; }
        }
        pthread_mutex_unlock(&nd->mu);
        if (!found) return SPERR_NOT_FOUND_;
        ULONG need = (ULONG)snap.size();
        if (!p) { *pcb = need; return S_OK; }
        if (*pcb < need) { *pcb = need; return (HRESULT)0x800700EA; }
        if (need > 0 && !tt_mem_writable(p, need)) return E_POINTER;
        if (need > 0) memcpy(p, snap.data(), need);
        *pcb = need;
        return S_OK;
    }
    HRESULT WINAPI SetStringValue(const WCHAR *nm, const WCHAR *val) override
    {
        std::u16string k, s;
        if (!safe_read_wstr(nm, &k, true) || !safe_read_wstr(val, &s, false)) return E_INVALIDARG;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            DWORD cb = (DWORD)((s.size() + 1) * sizeof(char16_t));
            return sp_reg_err_to_hr(sp_reg_set(hk, vn, SP_REG_SZ_, reinterpret_cast<const BYTE *>(s.c_str()), cb));
        }
        pthread_mutex_lock(&nd->mu);
        for (auto &v : nd->vals) {
            if (ascii_ieq(v.name, k)) { v.kind = 1; v.str = std::move(s); pthread_mutex_unlock(&nd->mu); return S_OK; }
        }
        SpDataKeyNode::Val nv; nv.name = std::move(k); nv.kind = 1; nv.str = std::move(s);
        nd->vals.push_back(std::move(nv));
        pthread_mutex_unlock(&nd->mu);
        return S_OK;
    }
    HRESULT WINAPI GetStringValue(const WCHAR *nm, WCHAR **out) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        *out = nullptr;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            DWORD type = 0, cb = 0;
            LONG err = sp_reg_query(hk, vn, &type, nullptr, &cb);
            if (err != 0) return sp_reg_err_to_hr(err);
            if (type != SP_REG_SZ_ && type != SP_REG_EXPAND_SZ_) return SPERR_NOT_FOUND_;
            if (cb > kMaxStreamBytes) return E_OUTOFMEMORY;
            std::vector<BYTE> buf;
            err = tt_sized_read(cb, ERROR_MORE_DATA, [&](DWORD &size) { buf.assign((size_t)size + 4, 0); return sp_reg_query(hk, vn, &type, buf.data(), &size); });
            if (err != 0) return sp_reg_err_to_hr(err);
            size_t chars = cb / 2;
            const char16_t *ws = reinterpret_cast<const char16_t *>(buf.data());
            while (chars > 0 && ws[chars - 1] == 0) chars--;
            std::u16string res(ws, chars);
            WCHAR *p = alloc_cotask_wstr(res);
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        std::u16string s; bool found = false;
        pthread_mutex_lock(&nd->mu);
        for (const auto &v : nd->vals) {
            if (ascii_ieq(v.name, k) && v.kind == 1) { s = v.str; found = true; break; }
        }
        pthread_mutex_unlock(&nd->mu);
        if (!found) return SPERR_NOT_FOUND_;
        WCHAR *p = alloc_cotask_wstr(s);
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI SetDWORD(const WCHAR *nm, DWORD dw) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            return sp_reg_err_to_hr(sp_reg_set(hk, vn, SP_REG_DWORD_, reinterpret_cast<const BYTE *>(&dw), sizeof(dw)));
        }
        pthread_mutex_lock(&nd->mu);
        for (auto &v : nd->vals) {
            if (ascii_ieq(v.name, k)) { v.kind = 2; v.dw = dw; pthread_mutex_unlock(&nd->mu); return S_OK; }
        }
        SpDataKeyNode::Val nv; nv.name = std::move(k); nv.kind = 2; nv.dw = dw;
        nd->vals.push_back(std::move(nv));
        pthread_mutex_unlock(&nd->mu);
        return S_OK;
    }
    HRESULT WINAPI GetDWORD(const WCHAR *nm, DWORD *pdw) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        if (!pdw || !tt_mem_writable(pdw, sizeof(DWORD))) return E_POINTER;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            DWORD type = 0, val = 0, cb = sizeof(val);
            LONG err = sp_reg_query(hk, vn, &type, reinterpret_cast<BYTE *>(&val), &cb);
            if (err != 0) return sp_reg_err_to_hr(err);
            if (type != SP_REG_DWORD_) return SPERR_NOT_FOUND_;
            *pdw = val;
            return S_OK;
        }
        bool found = false;
        DWORD val = 0;
        pthread_mutex_lock(&nd->mu);
        for (const auto &v : nd->vals) {
            if (ascii_ieq(v.name, k) && v.kind == 2) { val = v.dw; found = true; break; }
        }
        pthread_mutex_unlock(&nd->mu);
        if (found) { *pdw = val; return S_OK; }
        return SPERR_NOT_FOUND_;
    }
    HRESULT WINAPI OpenKey(const WCHAR *sub, ISpDataKey_ **pp) override
    {
        std::u16string k; if (!safe_read_wstr(sub, &k, false) || k.empty()) return E_INVALIDARG;
        if (!pp || !tt_mem_writable(pp, sizeof(ISpDataKey_ *))) return E_POINTER;
        *pp = nullptr;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            HANDLE subhk = nullptr;
            LONG err = sp_reg_open(hk, reinterpret_cast<const WCHAR *>(k.c_str()),
                                   ro ? SP_KEY_READ_ : SP_KEY_ALL_ACCESS_, &subhk);
            if (err == 5 && !ro) err = sp_reg_open(hk, reinterpret_cast<const WCHAR *>(k.c_str()), SP_KEY_READ_, &subhk);
            if (err != 0) return sp_reg_err_to_hr(err);
            auto *obj = new (std::nothrow) SpDataKeyObj(subhk, ro);
            if (!obj) { sp_reg_close(subhk); return E_OUTOFMEMORY; }
            *pp = obj;
            return S_OK;
        }
        std::shared_ptr<SpDataKeyNode> child;
        pthread_mutex_lock(&nd->mu);
        for (const auto &s : nd->subs) {
            if (ascii_ieq(s.first, k)) { child = s.second; break; }
        }
        pthread_mutex_unlock(&nd->mu);
        if (!child) return SPERR_NOT_FOUND_;
        auto *obj = new (std::nothrow) SpDataKeyObj(std::move(child));
        if (!obj) return E_OUTOFMEMORY;
        *pp = obj;
        return S_OK;
    }
    HRESULT WINAPI CreateKey(const WCHAR *sub, ISpDataKey_ **pp) override
    {
        std::u16string k; if (!safe_read_wstr(sub, &k, false) || k.empty()) return E_INVALIDARG;
        if (!pp || !tt_mem_writable(pp, sizeof(ISpDataKey_ *))) return E_POINTER;
        *pp = nullptr;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            HANDLE subhk = nullptr;
            LONG err = sp_reg_create(hk, reinterpret_cast<const WCHAR *>(k.c_str()), SP_KEY_ALL_ACCESS_, &subhk);
            if (err != 0) return sp_reg_err_to_hr(err);
            auto *obj = new (std::nothrow) SpDataKeyObj(subhk, false);
            if (!obj) { sp_reg_close(subhk); return E_OUTOFMEMORY; }
            *pp = obj;
            return S_OK;
        }
        std::shared_ptr<SpDataKeyNode> child;
        pthread_mutex_lock(&nd->mu);
        for (const auto &s : nd->subs) {
            if (ascii_ieq(s.first, k)) { child = s.second; break; }
        }
        if (!child) {
            child = std::make_shared<SpDataKeyNode>();
            nd->subs.emplace_back(std::move(k), child);
        }
        pthread_mutex_unlock(&nd->mu);
        auto *obj = new (std::nothrow) SpDataKeyObj(std::move(child));
        if (!obj) return E_OUTOFMEMORY;
        *pp = obj;
        return S_OK;
    }
    HRESULT WINAPI DeleteKey(const WCHAR *sub) override
    {
        std::u16string k; if (!safe_read_wstr(sub, &k, false) || k.empty()) return E_INVALIDARG;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) return sp_reg_err_to_hr(sp_reg_del_key(hk, reinterpret_cast<const WCHAR *>(k.c_str())));
        pthread_mutex_lock(&nd->mu);
        for (auto it = nd->subs.begin(); it != nd->subs.end(); ++it) {
            if (ascii_ieq(it->first, k)) { nd->subs.erase(it); pthread_mutex_unlock(&nd->mu); return S_OK; }
        }
        pthread_mutex_unlock(&nd->mu);
        return SPERR_NOT_FOUND_;
    }
    HRESULT WINAPI DeleteValue(const WCHAR *nm) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, true)) return E_INVALIDARG;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            const WCHAR *vn = nm ? reinterpret_cast<const WCHAR *>(k.c_str()) : nullptr;
            return sp_reg_err_to_hr(sp_reg_del_val(hk, vn));
        }
        pthread_mutex_lock(&nd->mu);
        for (auto it = nd->vals.begin(); it != nd->vals.end(); ++it) {
            if (ascii_ieq(it->name, k)) { nd->vals.erase(it); pthread_mutex_unlock(&nd->mu); return S_OK; }
        }
        pthread_mutex_unlock(&nd->mu);
        return SPERR_NOT_FOUND_;
    }
    HRESULT WINAPI EnumKeys(ULONG idx, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            WCHAR buf[512];
            DWORD cch = 512;
            LONG err = sp_reg_enum_key(hk, idx, buf, &cch);
            if (err != 0) return sp_reg_err_to_hr(err);
            std::u16string nm(reinterpret_cast<const char16_t *>(buf), cch);
            WCHAR *p = alloc_cotask_wstr(nm);
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        pthread_mutex_lock(&nd->mu);
        if (idx >= nd->subs.size()) { pthread_mutex_unlock(&nd->mu); return SPERR_NO_MORE_ITEMS_; }
        std::u16string nm = nd->subs[idx].first;
        pthread_mutex_unlock(&nd->mu);
        WCHAR *p = alloc_cotask_wstr(nm);
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI EnumValues(ULONG idx, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        HANDLE hk = nullptr; bool ro = false; std::shared_ptr<SpDataKeyNode> nd;
        if (!get_backing(&hk, &ro, &nd)) return E_HANDLE_;
        if (hk) {
            WCHAR buf[512];
            DWORD cch = 512;
            LONG err = sp_reg_enum_val(hk, idx, buf, &cch);
            if (err != 0) return sp_reg_err_to_hr(err);
            std::u16string nm(reinterpret_cast<const char16_t *>(buf), cch);
            WCHAR *p = alloc_cotask_wstr(nm);
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        pthread_mutex_lock(&nd->mu);
        if (idx >= nd->vals.size()) { pthread_mutex_unlock(&nd->mu); return SPERR_NO_MORE_ITEMS_; }
        std::u16string nm = nd->vals[idx].name;
        pthread_mutex_unlock(&nd->mu);
        WCHAR *p = alloc_cotask_wstr(nm);
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI SetKey(HANDLE hkey, BOOL fReadOnly) override
    {
        if (!hkey) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (hkey_ || node_) { pthread_mutex_unlock(&mu_); return SPERR_ALREADY_INITIALIZED_; }
        hkey_ = hkey;
        read_only_ = (fReadOnly != 0);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

class SpTokensEnumVariantObj final : public tt::Com<SpTokensEnumVariantObj, IEnumVARIANT_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComBox<ISpObjectToken_>> tokens_;
    ULONG pos_ = 0;
public:
    explicit SpTokensEnumVariantObj(std::vector<ComBox<ISpObjectToken_>> toks, ULONG pos = 0)
        : tokens_(std::move(toks)), pos_(pos) {}
    ~SpTokensEnumVariantObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumVARIANT_) {
            AddRef(); *out = static_cast<IEnumVARIANT_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt == 0) { if (pceltFetched) *pceltFetched = 0; return S_OK; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes)) return E_INVALIDARG;
        if (!rgVar || !tt_mem_writable(rgVar, bytes)) return E_POINTER;
        std::vector<ComBox<ISpObjectToken_>> out_items;
        pthread_mutex_lock(&mu_);
        while (out_items.size() < celt && pos_ < tokens_.size()) out_items.push_back(tokens_[pos_++]);
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < out_items.size(); i++) {
            tt_VariantInit(&rgVar[i]);
            IDispatch *d = nullptr;
            if (out_items[i] && out_items[i]->ptr &&
                out_items[i]->ptr->QueryInterface(IID_IDispatch_, (void **)&d) >= 0 && d) {
                rgVar[i].vt = VT_DISPATCH;
                rgVar[i].pdispVal = d;
            }
        }
        if (pceltFetched) *pceltFetched = (ULONG)out_items.size();
        return (out_items.size() == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t avail = (pos_ < tokens_.size()) ? (tokens_.size() - pos_) : 0u;
        bool s = (size_t)celt > avail;
        pos_ = s ? (ULONG)tokens_.size() : (ULONG)(pos_ + celt);
        pthread_mutex_unlock(&mu_);
        return s ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Reset() override { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumVARIANT_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto toks = tokens_;
        ULONG p = pos_;
        pthread_mutex_unlock(&mu_);
        auto *c = new (std::nothrow) SpTokensEnumVariantObj(std::move(toks), p);
        if (!c) { *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = c;
        return S_OK;
    }
};

class SpObjectTokenEnumObj final : public tt::Com<SpObjectTokenEnumObj, ISpObjectTokenEnumBuilder_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool initialized_ = false;
    std::u16string req_attribs_;
    std::u16string opt_attribs_;
    std::vector<ComBox<ISpObjectToken_>> tokens_;
    ULONG pos_ = 0;

    class SpeechTokensTearOff final : public ISpeechObjectTokens_ {
        SpObjectTokenEnumObj *p_;
    public:
        explicit SpeechTokensTearOff(SpObjectTokenEnumObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
        {
            static const DispEntry kTbl[] = { { "Count", 1 }, { "Item", 0 }, { "_NewEnum", -4 } };
            return dispatch_get_ids(kTbl, 3, g, nm, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            if (res) tt_VariantInit(res);
            if (id == 1 && (flags & DISPATCH_PROPERTYGET_)) {
                LONG c = 0; HRESULT hr = get_Count(&c);
                if (hr >= 0 && res) { res->vt = VT_I4; res->lVal = c; }
                return hr;
            }
            if (id == 0 && (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) {
                if (!dp || !tt_mem_readable(dp, sizeof(DISPPARAMS)) || dp->cArgs < 1 || !dp->rgvarg ||
                    !tt_mem_readable(dp->rgvarg, sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
                VARIANT v; HRESULT hr = safe_copy_variant_ind(&dp->rgvarg[0], &v);
                if (hr < 0) return hr;
                LONG idx = (v.vt == VT_I4) ? v.lVal : (v.vt == VT_I2 ? v.iVal : -1);
                bool ok = (v.vt == VT_I4 || v.vt == VT_I2);
                tt_VariantClear(&v);
                if (!ok) return DISP_E_TYPEMISMATCH;
                ISpeechObjectToken_ *tok = nullptr;
                hr = Item(idx, &tok);
                if (hr >= 0) {
                    if (res) { res->vt = VT_DISPATCH; res->pdispVal = tok; }
                    else if (tok) tok->Release();
                }
                return hr;
            }
            if (id == -4 && (flags & DISPATCH_PROPERTYGET_)) {
                IUnknown *en = nullptr; HRESULT hr = get__NewEnum(&en);
                if (hr >= 0) {
                    if (res) { res->vt = VT_UNKNOWN; res->punkVal = en; }
                    else if (en) en->Release();
                }
                return hr;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI get_Count(LONG *count) override
        {
            if (!count || !tt_mem_writable(count, sizeof(LONG))) return E_POINTER;
            ULONG u = 0; HRESULT hr = p_->GetCount(&u);
            if (hr >= 0) *count = (LONG)u;
            return hr;
        }
        HRESULT WINAPI Item(LONG idx, ISpeechObjectToken_ **token) override
        {
            if (!token || !tt_mem_writable(token, sizeof(ISpeechObjectToken_ *))) return E_POINTER;
            if (idx < 0) return E_INVALIDARG;
            ISpObjectToken_ *sp = nullptr;
            HRESULT hr = p_->Item((ULONG)idx, &sp);
            if (hr < 0) return hr;
            ISpeechObjectToken_ *st = nullptr;
            hr = sp->QueryInterface(IID_ISpeechObjectToken_, (void **)&st);
            sp->Release();
            if (hr >= 0) *token = st;
            return hr;
        }
        HRESULT WINAPI get__NewEnum(IUnknown **ppenum) override
        {
            if (!ppenum || !tt_mem_writable(ppenum, sizeof(IUnknown *))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (!p_->initialized_) { pthread_mutex_unlock(&p_->mu_); return SPERR_UNINITIALIZED_; }
            auto toks = p_->tokens_;
            pthread_mutex_unlock(&p_->mu_);
            auto *ev = new (std::nothrow) SpTokensEnumVariantObj(std::move(toks));
            if (!ev) { *ppenum = nullptr; return E_OUTOFMEMORY; }
            *ppenum = static_cast<IUnknown *>(ev);
            return S_OK;
        }
    };
    SpeechTokensTearOff disp_{ this };
    bool expose_disp_ = true;
public:
    explicit SpObjectTokenEnumObj(bool expose_disp = true) : expose_disp_(expose_disp) {}
    ~SpObjectTokenEnumObj() { pthread_mutex_destroy(&mu_); }

    void mark_initialized()
    {
        pthread_mutex_lock(&mu_); initialized_ = true; pthread_mutex_unlock(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumSpObjectTokens_ || *riid == IID_ISpObjectTokenEnumBuilder_) {
            AddRef(); *out = static_cast<ISpObjectTokenEnumBuilder_ *>(this); return S_OK;
        }
        if (expose_disp_ && (*riid == IID_IDispatch_ || *riid == IID_ISpeechObjectTokens_)) {
            AddRef(); *out = static_cast<ISpeechObjectTokens_ *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpObjectTokenEnumBuilder_ *>(this), *riid, out);
    }
    HRESULT WINAPI Next(ULONG celt, ISpObjectToken_ **pelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_POINTER;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)celt, sizeof(ISpObjectToken_ *), &bytes)) return E_INVALIDARG;
            if (!pelt || !tt_mem_writable(pelt, bytes)) return E_POINTER;
        }
        std::vector<ComBox<ISpObjectToken_>> out_items;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        while (out_items.size() < celt && pos_ < tokens_.size()) {
            out_items.push_back(tokens_[pos_++]);
        }
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < out_items.size(); i++) {
            if (out_items[i] && out_items[i]->ptr) { tt::AppCall app; out_items[i]->ptr->AddRef(); }
            pelt[i] = out_items[i] ? out_items[i]->ptr : nullptr;
        }
        if (pceltFetched) *pceltFetched = (ULONG)out_items.size();
        return (out_items.size() == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        size_t avail = (pos_ < tokens_.size()) ? (tokens_.size() - pos_) : 0u;
        bool short_skip = (size_t)celt > avail;
        pos_ = short_skip ? (ULONG)tokens_.size() : (ULONG)(pos_ + celt);
        pthread_mutex_unlock(&mu_);
        return short_skip ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumSpObjectTokens_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumSpObjectTokens_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        auto toks = tokens_;
        ULONG p = pos_;
        std::u16string req = req_attribs_, opt = opt_attribs_;
        pthread_mutex_unlock(&mu_);
        auto *c = new (std::nothrow) SpObjectTokenEnumObj();
        if (!c) { *pp = nullptr; return E_OUTOFMEMORY; }
        c->initialized_ = true;
        c->tokens_ = std::move(toks);
        c->pos_ = p;
        c->req_attribs_ = std::move(req);
        c->opt_attribs_ = std::move(opt);
        *pp = c;
        return S_OK;
    }
    HRESULT WINAPI Item(ULONG idx, ISpObjectToken_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(ISpObjectToken_ *))) return E_POINTER;
        ComBox<ISpObjectToken_> b;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        if (idx >= tokens_.size()) { pthread_mutex_unlock(&mu_); return SPERR_NO_MORE_ITEMS_; }
        b = tokens_[idx];
        pthread_mutex_unlock(&mu_);
        if (b && b->ptr) { tt::AppCall app; b->ptr->AddRef(); }
        *pp = b ? b->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetCount(ULONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(ULONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        ULONG cnt = (ULONG)tokens_.size();
        pthread_mutex_unlock(&mu_);
        *p = cnt;
        return S_OK;
    }
    HRESULT WINAPI SetAttribs(const WCHAR *req, const WCHAR *opt) override
    {
        std::u16string r, o;
        if (!safe_read_wstr(req, &r, true) || !safe_read_wstr(opt, &o, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (initialized_) { pthread_mutex_unlock(&mu_); return SPERR_ALREADY_INITIALIZED_; }
        req_attribs_ = std::move(r);
        opt_attribs_ = std::move(o);
        initialized_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddTokens(ULONG cTokens, ISpObjectToken_ **pToken) override
    {
        if (cTokens == 0) return S_OK;
        constexpr ULONG kMaxTokens = 65536u;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cTokens, sizeof(ISpObjectToken_ *), &bytes)) return E_INVALIDARG;
        if (!pToken || !tt_mem_readable(pToken, bytes)) return E_INVALIDARG;
        if (cTokens > kMaxTokens) return E_OUTOFMEMORY;
        std::u16string req;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        if (tokens_.size() >= kMaxTokens || cTokens > kMaxTokens - tokens_.size()) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        req = req_attribs_;
        pthread_mutex_unlock(&mu_);
        std::vector<ComBox<ISpObjectToken_>> add;
        add.reserve(std::min<size_t>(cTokens, 256u));
        for (ULONG i = 0; i < cTokens; i++) {
            if (!pToken[i] || !(req.empty() ? tt_probe_com_slots(pToken[i], {}) : tt_probe_com_slots(pToken[i], {24}))) return E_INVALIDARG;
            if (!req.empty()) {
                BOOL match = FALSE;
                HRESULT mhr;
                { tt::AppCall app; mhr = pToken[i]->MatchesAttributes(reinterpret_cast<const WCHAR *>(req.c_str()), &match); }
                if (mhr < 0 || !match) continue;
            }
            { tt::AppCall app; pToken[i]->AddRef(); }
            add.push_back(adopt_com(pToken[i]));
        }
        pthread_mutex_lock(&mu_);
        if (tokens_.size() > kMaxTokens || add.size() > kMaxTokens - tokens_.size()) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &b : add) tokens_.push_back(std::move(b));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddTokensFromDataKey(ISpDataKey_ *, const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI AddTokensFromTokenEnum(IEnumSpObjectTokens_ *e) override
    {
        if (!e || !tt_probe_com_slots(e, {7, 8})) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        ULONG count = 0;
        HRESULT ghr;
        { tt::AppCall app; ghr = e->GetCount(&count); }
        if (ghr < 0) return S_OK;
        tt::CallRefs refs;
        for (ULONG i = 0; i < count && i < 1024; i++) {
            ISpObjectToken_ *tok = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = e->Item(i, &tok); }
            if (ihr >= 0 && tok) {
                if (!tt_probe_com_iface(tok, 3, true)) return E_POINTER; /* unreadable vtable: cannot even Release */
                hold_com_safe(refs, tok);
                HRESULT hr = AddTokens(1, &tok);
                refs.undo(tok);
                if (hr < 0) return hr;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Sort(const WCHAR *firstId) override
    {
        std::u16string first;
        if (!safe_read_wstr(firstId, &first, true)) return E_INVALIDARG;
        std::vector<ComBox<ISpObjectToken_>> snap;
        std::u16string opt;
        pthread_mutex_lock(&mu_);
        if (!initialized_) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        snap = tokens_;
        opt = opt_attribs_;
        pthread_mutex_unlock(&mu_);
        auto clauses = sp_split_semi(opt);
        struct Ranked {
            ComBox<ISpObjectToken_> tok;
            bool is_first = false;
            std::vector<uint8_t> score;
        };
        std::vector<Ranked> ranked;
        ranked.reserve(snap.size());
        for (auto &b : snap) {
            Ranked r;
            r.tok = b;
            if (b && b->ptr) {
                if (!first.empty() && tt_probe_com_slots(b->ptr, {16})) {
                    WCHAR *idw = nullptr;
                    HRESULT ihr;
                    { tt::AppCall app; ihr = b->ptr->GetId(&idw); }
                    if (ihr >= 0 && idw) {
                        std::u16string ids;
                        safe_read_wstr(idw, &ids, true);
                        tt_CoTaskMemFree(idw);
                        r.is_first = ascii_ieq(ids, first);
                    }
                }
                if (!clauses.empty()) r.score = sp_token_opt_score(b->ptr, clauses);
            }
            ranked.push_back(std::move(r));
        }
        std::stable_sort(ranked.begin(), ranked.end(), [](const Ranked &a, const Ranked &b) {
            if (a.is_first != b.is_first) return a.is_first > b.is_first;
            return a.score > b.score;
        });
        std::vector<ComBox<ISpObjectToken_>> sorted;
        sorted.reserve(ranked.size());
        for (auto &r : ranked) sorted.push_back(std::move(r.tok));
        pthread_mutex_lock(&mu_);
        tokens_ = std::move(sorted);
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

static ISpObjectToken_ *sp_create_token_iface(const std::u16string &cat_id, const std::u16string &tok_id,
                                              bool synthetic_voice = false);

struct ISpeechDataKey_ : IDispatch {
    virtual HRESULT WINAPI SetBinaryValue(BSTR name, VARIANT value) = 0;
    virtual HRESULT WINAPI GetBinaryValue(BSTR name, VARIANT *value) = 0;
    virtual HRESULT WINAPI SetStringValue(BSTR name, BSTR value) = 0;
    virtual HRESULT WINAPI GetStringValue(BSTR name, BSTR *value) = 0;
    virtual HRESULT WINAPI SetLongValue(BSTR name, LONG value) = 0;
    virtual HRESULT WINAPI GetLongValue(BSTR name, LONG *value) = 0;
    virtual HRESULT WINAPI OpenKey(BSTR name, ISpeechDataKey_ **key) = 0;
    virtual HRESULT WINAPI CreateKey(BSTR name, ISpeechDataKey_ **key) = 0;
    virtual HRESULT WINAPI DeleteKey(BSTR name) = 0;
    virtual HRESULT WINAPI DeleteValue(BSTR name) = 0;
    virtual HRESULT WINAPI EnumKeys(LONG index, BSTR *name) = 0;
    virtual HRESULT WINAPI EnumValues(LONG index, BSTR *value) = 0;
};

struct ISpeechObjectTokenCategory_ : IDispatch {
    virtual HRESULT WINAPI get_Id(BSTR *id) = 0;
    virtual HRESULT WINAPI put_Default(BSTR token) = 0;
    virtual HRESULT WINAPI get_Default(BSTR *token) = 0;
    virtual HRESULT WINAPI SetId(BSTR id, VARIANT_BOOL created) = 0;
    virtual HRESULT WINAPI GetDataKey(LONG location, ISpeechDataKey_ **key) = 0;
    virtual HRESULT WINAPI EnumerateTokens(BSTR required, BSTR optional, IUnknown **tokens) = 0;
};

class SpeechDataKeyObj final : public tt::Com<SpeechDataKeyObj, ISpeechDataKey_> {
    ComBox<ISpDataKey_> inner_;
public:
    explicit SpeechDataKeyObj(ISpDataKey_ *dk)
    {
        if (dk) { { tt::AppCall app; dk->AddRef(); } inner_ = adopt_com(dk); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_ISpeechDataKey_) {
            AddRef(); *out = static_cast<ISpeechDataKey_ *>(this); return S_OK;
        }
        if (*riid == IID_ISpDataKey_ && inner_ && inner_->ptr) {
            tt::AppCall app;
            return inner_->ptr->QueryInterface(*riid, out);
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
    {
        static const DispEntry kTbl[] = {
            { "SetBinaryValue", 1 }, { "GetBinaryValue", 2 }, { "SetStringValue", 3 }, { "GetStringValue", 4 },
            { "SetLongValue", 5 }, { "GetLongValue", 6 }, { "OpenKey", 7 }, { "CreateKey", 8 },
            { "DeleteKey", 9 }, { "DeleteValue", 10 }, { "EnumKeys", 11 }, { "EnumValues", 12 },
        };
        return dispatch_get_ids(kTbl, 12, g, nm, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI SetBinaryValue(BSTR name, VARIANT value) override
    {
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        VARIANT v{};
        HRESULT hr = safe_copy_variant_ind(&value, &v);
        if (hr < 0) return hr;
        BYTE *buf = nullptr;
        size_t buf_len = 0;
        tt::UnwindUndo buf_undo(nullptr, free);
        if (v.vt == (VT_ARRAY | VT_UI1) && v.parray) {
            using fn_b = HRESULT (WINAPI *)(void *, UINT, LONG *);
            using fn_a = HRESULT (WINAPI *)(void *, void **);
            using fn_u = HRESULT (WINAPI *)(void *);
            auto lb_fn = lookup_fn<fn_b>("oleaut32", "SafeArrayGetLBound");
            auto ub_fn = lookup_fn<fn_b>("oleaut32", "SafeArrayGetUBound");
            auto ac_fn = lookup_fn<fn_a>("oleaut32", "SafeArrayAccessData");
            auto ua_fn = lookup_fn<fn_u>("oleaut32", "SafeArrayUnaccessData");
            LONG lb = 0, ub = -1;
            if (!lb_fn || !ub_fn || !ac_fn || !ua_fn ||
                lb_fn(v.parray, 1, &lb) < 0 || ub_fn(v.parray, 1, &ub) < 0) {
                tt_VariantClear(&v); return E_INVALIDARG;
            }
            if (ub >= lb) {
                uint64_t cnt64 = (uint64_t)((int64_t)ub - (int64_t)lb) + 1u;
                if (cnt64 > (64u << 20)) { tt_VariantClear(&v); return E_OUTOFMEMORY; }
                size_t cnt = (size_t)cnt64;
                void *raw = nullptr;
                if (ac_fn(v.parray, &raw) >= 0 && raw) {
                    if (tt_mem_readable(raw, cnt)) {
                        buf = (BYTE *)malloc(cnt);
                        if (!buf) { ua_fn(v.parray); tt_VariantClear(&v); return E_OUTOFMEMORY; }
                        buf_undo.held(buf);
                        memcpy(buf, raw, cnt);
                        buf_len = cnt;
                    }
                    ua_fn(v.parray);
                }
            }
        } else if (v.vt != VT_EMPTY) {
            tt_VariantClear(&v);
            return E_INVALIDARG;
        }
        tt_VariantClear(&v);
        { tt::AppCall app; hr = inner_->ptr->SetData(name, (ULONG)buf_len, buf); }
        buf_undo.end();
        free(buf);
        return hr;
    }
    HRESULT WINAPI GetBinaryValue(BSTR name, VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(value);
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        ULONG cb = 0;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->GetData(name, &cb, nullptr); }
        if (hr < 0) return hr;
        if (cb > (64u << 20)) return E_OUTOFMEMORY;
        BYTE *buf = nullptr;
        tt::UnwindUndo buf_undo(nullptr, free);
        ULONG cb2 = cb;
        if (cb > 0) {
            buf = (BYTE *)calloc(1, cb);
            if (!buf) return E_OUTOFMEMORY;
            buf_undo.held(buf);
            { tt::AppCall app; hr = inner_->ptr->GetData(name, &cb2, buf); }
            if (hr < 0) { buf_undo.end(); free(buf); return hr; }
            if (cb2 > cb) { buf_undo.end(); free(buf); return E_FAIL; }
        }
        using fn_cv = void *(WINAPI *)(VARTYPE, LONG, ULONG);
        using fn_a = HRESULT (WINAPI *)(void *, void **);
        using fn_u = HRESULT (WINAPI *)(void *);
        using fn_d = HRESULT (WINAPI *)(void *);
        auto cv = lookup_fn<fn_cv>("oleaut32", "SafeArrayCreateVector");
        auto ac = lookup_fn<fn_a>("oleaut32", "SafeArrayAccessData");
        auto ua = lookup_fn<fn_u>("oleaut32", "SafeArrayUnaccessData");
        auto ds = lookup_fn<fn_d>("oleaut32", "SafeArrayDestroy");
        if (!cv || !ac || !ua || !ds) { buf_undo.end(); free(buf); return E_FAIL; }
        void *sa = cv(VT_UI1, 0, cb2);
        if (!sa) { buf_undo.end(); free(buf); return E_OUTOFMEMORY; }
        if (cb2 > 0) {
            void *raw = nullptr;
            if (ac(sa, &raw) < 0 || !raw) { ds(sa); buf_undo.end(); free(buf); return E_FAIL; }
            memcpy(raw, buf, cb2);
            ua(sa);
        }
        buf_undo.end();
        free(buf);
        value->vt = VT_ARRAY | VT_UI1;
        value->parray = static_cast<SAFEARRAY *>(sa);
        return S_OK;
    }
    HRESULT WINAPI SetStringValue(BSTR name, BSTR value) override
    {
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner_->ptr->SetStringValue(name, value);
    }
    HRESULT WINAPI GetStringValue(BSTR name, BSTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        *value = nullptr;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        WCHAR *w = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->GetStringValue(name, &w); }
        if (hr < 0) return hr;
        BSTR b = tt_SysAllocString(w);
        tt_CoTaskMemFree(w);
        if (!b) return E_OUTOFMEMORY;
        *value = b;
        return S_OK;
    }
    HRESULT WINAPI SetLongValue(BSTR name, LONG value) override
    {
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner_->ptr->SetDWORD(name, (DWORD)value);
    }
    HRESULT WINAPI GetLongValue(BSTR name, LONG *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(LONG))) return E_POINTER;
        *value = 0;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        DWORD dw = 0;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->GetDWORD(name, &dw); }
        if (hr < 0) return hr;
        *value = (LONG)dw;
        return S_OK;
    }
    HRESULT WINAPI OpenKey(BSTR name, ISpeechDataKey_ **key) override
    {
        if (!key || !tt_mem_writable(key, sizeof(void *))) return E_POINTER;
        *key = nullptr;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        ISpDataKey_ *sub = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->OpenKey(name, &sub); }
        if (hr < 0 || !sub) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(sub, 3, true)) return E_POINTER;
        tt::CallRefs refs;
        hold_com_safe(refs, sub);
        auto *w = new (std::nothrow) SpeechDataKeyObj(sub);
        refs.undo(sub);
        if (!w) return E_OUTOFMEMORY;
        *key = static_cast<ISpeechDataKey_ *>(w);
        return S_OK;
    }
    HRESULT WINAPI CreateKey(BSTR name, ISpeechDataKey_ **key) override
    {
        if (!key || !tt_mem_writable(key, sizeof(void *))) return E_POINTER;
        *key = nullptr;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        ISpDataKey_ *sub = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->CreateKey(name, &sub); }
        if (hr < 0 || !sub) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(sub, 3, true)) return E_POINTER;
        tt::CallRefs refs;
        hold_com_safe(refs, sub);
        auto *w = new (std::nothrow) SpeechDataKeyObj(sub);
        refs.undo(sub);
        if (!w) return E_OUTOFMEMORY;
        *key = static_cast<ISpeechDataKey_ *>(w);
        return S_OK;
    }
    HRESULT WINAPI DeleteKey(BSTR name) override
    {
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner_->ptr->DeleteKey(name);
    }
    HRESULT WINAPI DeleteValue(BSTR name) override
    {
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner_->ptr->DeleteValue(name);
    }
    HRESULT WINAPI EnumKeys(LONG index, BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(BSTR))) return E_POINTER;
        *name = nullptr;
        if (index < 0) return E_INVALIDARG;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        WCHAR *w = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->EnumKeys((ULONG)index, &w); }
        if (hr < 0) return hr;
        BSTR b = tt_SysAllocString(w);
        tt_CoTaskMemFree(w);
        if (!b) return E_OUTOFMEMORY;
        *name = b;
        return S_OK;
    }
    HRESULT WINAPI EnumValues(LONG index, BSTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        *value = nullptr;
        if (index < 0) return E_INVALIDARG;
        if (!inner_ || !inner_->ptr) return E_UNEXPECTED_;
        WCHAR *w = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = inner_->ptr->EnumValues((ULONG)index, &w); }
        if (hr < 0) return hr;
        BSTR b = tt_SysAllocString(w);
        tt_CoTaskMemFree(w);
        if (!b) return E_OUTOFMEMORY;
        *value = b;
        return S_OK;
    }
};

class SpObjectTokenCategoryObj final : public tt::Com<SpObjectTokenCategoryObj, ISpObjectTokenCategory_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool initialized_ = false;
    bool synthetic_voices_ = false;
    std::u16string cat_id_;
    std::u16string def_tok_id_;
    SpDataKeyObj key_{};
    class SpeechCatTearOff final : public ISpeechObjectTokenCategory_ {
        SpObjectTokenCategoryObj *p_;
    public:
        explicit SpeechCatTearOff(SpObjectTokenCategoryObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG   WINAPI AddRef() override { return p_->AddRef(); }
        ULONG   WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
        {
            static const DispEntry kTbl[] = {
                { "Id", 1 }, { "Default", 2 }, { "SetId", 3 }, { "GetDataKey", 4 }, { "EnumerateTokens", 5 },
            };
            return dispatch_get_ids(kTbl, 5, g, nm, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            if (res) tt_VariantInit(res);
            if (id == 1 && (flags & DISPATCH_PROPERTYGET_)) {
                BSTR b = nullptr; HRESULT hr = get_Id(&b);
                if (hr >= 0) { if (res) { res->vt = VT_BSTR; res->bstrVal = b; } else tt_SysFreeString(b); }
                return hr;
            }
            if (id == 2 && (flags & DISPATCH_PROPERTYGET_)) {
                BSTR b = nullptr; HRESULT hr = get_Default(&b);
                if (hr >= 0) { if (res) { res->vt = VT_BSTR; res->bstrVal = b; } else tt_SysFreeString(b); }
                return hr;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI get_Id(BSTR *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof(BSTR))) return E_POINTER;
            *id = nullptr;
            WCHAR *w = nullptr; HRESULT hr = p_->GetId(&w);
            if (hr < 0) return hr;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *id = b;
            return S_OK;
        }
        HRESULT WINAPI put_Default(BSTR token) override { return p_->SetDefaultTokenId(token); }
        HRESULT WINAPI get_Default(BSTR *token) override
        {
            if (!token || !tt_mem_writable(token, sizeof(BSTR))) return E_POINTER;
            *token = nullptr;
            WCHAR *w = nullptr; HRESULT hr = p_->GetDefaultTokenId(&w);
            if (hr < 0) return hr;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *token = b;
            return S_OK;
        }
        HRESULT WINAPI SetId(BSTR id, VARIANT_BOOL created) override { return p_->SetId(id, created ? TRUE : FALSE); }
        HRESULT WINAPI GetDataKey(LONG location, ISpeechDataKey_ **key) override
        {
            if (!key || !tt_mem_writable(key, sizeof(void *))) return E_POINTER;
            *key = nullptr;
            ISpDataKey_ *dk = nullptr;
            HRESULT hr = p_->GetDataKey((DWORD)location, &dk);
            if (hr < 0 || !dk) return hr < 0 ? hr : E_FAIL;
            auto *w = new (std::nothrow) SpeechDataKeyObj(dk);
            dk->Release();
            if (!w) return E_OUTOFMEMORY;
            *key = static_cast<ISpeechDataKey_ *>(w);
            return S_OK;
        }
        HRESULT WINAPI EnumerateTokens(BSTR req, BSTR opt, IUnknown **tokens) override
        {
            if (!tokens || !tt_mem_writable(tokens, sizeof(void *))) return E_POINTER;
            *tokens = nullptr;
            IEnumSpObjectTokens_ *en = nullptr;
            HRESULT hr = p_->EnumTokens(req, opt, &en);
            if (hr < 0 || !en) return hr < 0 ? hr : E_FAIL;
            hr = en->QueryInterface(IID_ISpeechObjectTokens_, (void **)tokens);
            en->Release();
            return hr;
        }
    };
    SpeechCatTearOff disp_{ this };
public:
    ~SpObjectTokenCategoryObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpDataKey_ || *riid == IID_ISpObjectTokenCategory_) {
            AddRef(); *out = static_cast<ISpObjectTokenCategory_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_ || *riid == IID_ISpeechObjectTokenCategory_) {
            AddRef(); *out = static_cast<ISpeechObjectTokenCategory_ *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpObjectTokenCategory_ *>(this), *riid, out);
    }
    HRESULT WINAPI SetData(const WCHAR *a, ULONG b, const BYTE *c) override { return key_.SetData(a, b, c); }
    HRESULT WINAPI GetData(const WCHAR *a, ULONG *b, BYTE *c) override { return key_.GetData(a, b, c); }
    HRESULT WINAPI SetStringValue(const WCHAR *a, const WCHAR *b) override { return key_.SetStringValue(a, b); }
    HRESULT WINAPI GetStringValue(const WCHAR *a, WCHAR **b) override { return key_.GetStringValue(a, b); }
    HRESULT WINAPI SetDWORD(const WCHAR *a, DWORD b) override { return key_.SetDWORD(a, b); }
    HRESULT WINAPI GetDWORD(const WCHAR *a, DWORD *b) override { return key_.GetDWORD(a, b); }
    HRESULT WINAPI OpenKey(const WCHAR *a, ISpDataKey_ **b) override { return key_.OpenKey(a, b); }
    HRESULT WINAPI CreateKey(const WCHAR *a, ISpDataKey_ **b) override { return key_.CreateKey(a, b); }
    HRESULT WINAPI DeleteKey(const WCHAR *a) override { return key_.DeleteKey(a); }
    HRESULT WINAPI DeleteValue(const WCHAR *a) override { return key_.DeleteValue(a); }
    HRESULT WINAPI EnumKeys(ULONG a, WCHAR **b) override { return key_.EnumKeys(a, b); }
    HRESULT WINAPI EnumValues(ULONG a, WCHAR **b) override { return key_.EnumValues(a, b); }

    HRESULT WINAPI SetId(const WCHAR *id, BOOL fCreate) override
    {
        pthread_mutex_lock(&mu_);
        if (initialized_) { pthread_mutex_unlock(&mu_); return SPERR_ALREADY_INITIALIZED_; }
        pthread_mutex_unlock(&mu_);
        std::u16string u; if (!safe_read_wstr(id, &u, false) || u.empty()) return E_INVALIDARG;
        HANDLE root = nullptr; std::u16string sub;
        if (!sp_parse_reg_path(u, &root, &sub) || sub.empty()) return SPERR_INVALID_REGISTRY_KEY_;
        HANDLE hk = nullptr;
        LONG err = fCreate
            ? sp_reg_create(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_ALL_ACCESS_, &hk)
            : sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_ALL_ACCESS_, &hk);
        if (err == 5 && !fCreate) {
            err = sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_READ_, &hk);
        }
        bool synth = false;
        if (err != 0) {
            if (sp_is_spcat_voices(u) || sp_is_spcat_audioout(u)) {
                synth = true;
            } else {
                return (err == 2 || err == 3) ? SPERR_NOT_FOUND_ : sp_reg_err_to_hr(err);
            }
        }
        pthread_mutex_lock(&mu_);
        if (initialized_) {
            pthread_mutex_unlock(&mu_);
            if (hk) sp_reg_close(hk);
            return SPERR_ALREADY_INITIALIZED_;
        }
        cat_id_ = std::move(u);
        synthetic_voices_ = synth;
        if (hk) key_.reset_key(hk, false);
        initialized_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetId(WCHAR **out) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::u16string u = cat_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        *out = nullptr;
        WCHAR *p = alloc_cotask_wstr(u);
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI GetDataKey(DWORD, ISpDataKey_ **pp) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        bool synth = synthetic_voices_;
        std::u16string u = cat_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (!pp || !tt_mem_writable(pp, sizeof(ISpDataKey_ *))) return E_POINTER;
        *pp = nullptr;
        if (synth) { /* no backing registry key: in-memory category key */
            auto *o = new (std::nothrow) SpDataKeyObj(std::make_shared<SpDataKeyNode>());
            *pp = o;
            return o ? S_OK : E_OUTOFMEMORY;
        }
        HANDLE root = nullptr; std::u16string sub;
        if (!sp_parse_reg_path(u, &root, &sub)) return SPERR_INVALID_REGISTRY_KEY_;
        HANDLE hk = nullptr;
        LONG err = sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_ALL_ACCESS_, &hk);
        if (err == 5) err = sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_READ_, &hk);
        if (err != 0) return sp_reg_err_to_hr(err);
        auto *o = new (std::nothrow) SpDataKeyObj(hk, false);
        if (!o) { sp_reg_close(hk); *pp = nullptr; return E_OUTOFMEMORY; }
        *pp = o;
        return S_OK;
    }
    HRESULT WINAPI EnumTokens(const WCHAR *req, const WCHAR *opt, IEnumSpObjectTokens_ **pp) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::u16string cid = cat_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (!pp || !tt_mem_writable(pp, sizeof(IEnumSpObjectTokens_ *))) return E_POINTER;
        auto *e = new (std::nothrow) SpObjectTokenEnumObj();
        if (!e) { *pp = nullptr; return E_OUTOFMEMORY; }
        HRESULT hr = e->SetAttribs(req, opt);
        if (hr < 0) { e->Release(); return hr; }
        static const WCHAR kTokens[] = { 'T','o','k','e','n','s',0 };
        ISpDataKey_ *toks_key = nullptr;
        if (key_.OpenKey(kTokens, &toks_key) >= 0 && toks_key) {
            for (ULONG idx = 0; idx < 1024; idx++) {
                WCHAR *subnm = nullptr;
                if (toks_key->EnumKeys(idx, &subnm) < 0 || !subnm) break;
                std::u16string sub;
                safe_read_wstr(subnm, &sub, true);
                tt_CoTaskMemFree(subnm);
                if (sub.empty()) continue;
                std::u16string full_id = cid + u"\\Tokens\\" + sub;
                ISpObjectToken_ *iface = sp_create_token_iface(cid, full_id, false);
                if (iface) {
                    e->AddTokens(1, &iface);
                    iface->Release();
                }
            }
            toks_key->Release();
        }
        ULONG cnt = 0;
        e->GetCount(&cnt);
        if (cnt == 0 && sp_is_spcat_voices(cid)) {
            ISpObjectToken_ *iface = sp_create_token_iface(cid, sp_default_voice_id(), true);
            if (iface) {
                e->AddTokens(1, &iface);
                iface->Release();
            }
        }
        WCHAR *def_id = nullptr;
        if (GetDefaultTokenId(&def_id) >= 0 && def_id) {
            e->Sort(def_id);
            tt_CoTaskMemFree(def_id);
        } else {
            e->Sort(nullptr);
        }
        *pp = e;
        return S_OK;
    }
    HRESULT WINAPI SetDefaultTokenId(const WCHAR *id) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        std::u16string u; if (!safe_read_wstr(id, &u, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); def_tok_id_ = std::move(u); pthread_mutex_unlock(&mu_);
        static const WCHAR kDef[] = { 'D','e','f','a','u','l','t','T','o','k','e','n','I','d',0 };
        key_.SetStringValue(kDef, id);
        return S_OK;
    }
    HRESULT WINAPI GetDefaultTokenId(WCHAR **out) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::u16string u = def_tok_id_;
        std::u16string cid = cat_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        *out = nullptr;
        if (!u.empty()) {
            WCHAR *p = alloc_cotask_wstr(u);
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        static const WCHAR kDef[] = { 'D','e','f','a','u','l','t','T','o','k','e','n','I','d',0 };
        static const WCHAR kDefDef[] = { 'D','e','f','a','u','l','t','D','e','f','a','u','l','t','T','o','k','e','n','I','d',0 };
        if (key_.GetStringValue(kDef, out) >= 0) return S_OK;
        if (key_.GetStringValue(kDefDef, out) >= 0) return S_OK;
        if (sp_is_spcat_voices(cid)) {
            WCHAR *p = alloc_cotask_wstr(sp_default_voice_id());
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        if (sp_is_spcat_audioout(cid)) {
            WCHAR *p = alloc_cotask_wstr(sp_default_audioout_id());
            if (!p) return E_OUTOFMEMORY;
            *out = p;
            return S_OK;
        }
        return SPERR_NOT_FOUND_;
    }
};

class SpObjectTokenObj final : public tt::Com<SpObjectTokenObj, ISpObjectToken_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool initialized_ = false;
    bool synthetic_ = false;
    std::u16string cat_id_;
    std::u16string tok_id_;
    SpDataKeyObj key_{};

    class SpeechTokenTearOff final : public ISpeechObjectToken_ {
        SpObjectTokenObj *p_;
    public:
        explicit SpeechTokenTearOff(SpObjectTokenObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
        {
            static const DispEntry kTbl[] = {
                { "Id", 1 }, { "DataKey", 2 }, { "Category", 3 }, { "GetDescription", 4 },
                { "SetId", 5 }, { "GetAttribute", 6 }, { "CreateInstance", 7 }, { "Remove", 8 },
                { "GetStorageFileName", 9 }, { "RemoveStorageFileName", 10 },
                { "IsUISupported", 11 }, { "DisplayUI", 12 }, { "MatchesAttributes", 13 },
            };
            return dispatch_get_ids(kTbl, 13, g, nm, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            if (res) tt_VariantInit(res);
            if (id == 1 && (flags & DISPATCH_PROPERTYGET_)) {
                BSTR b = nullptr; HRESULT hr = get_Id(&b);
                if (hr >= 0) { if (res) { res->vt = VT_BSTR; res->bstrVal = b; } else tt_SysFreeString(b); }
                return hr;
            }
            if (id == 4 && (flags & DISPATCH_METHOD_)) {
                LONG locale = 0;
                if (dp && tt_mem_readable(dp, sizeof(DISPPARAMS)) && dp->cArgs >= 1) {
                    if (!dp->rgvarg || !tt_mem_readable(dp->rgvarg, sizeof(VARIANT))) return E_POINTER;
                    VARIANT v; HRESULT hr = safe_copy_variant_ind(&dp->rgvarg[0], &v);
                    if (hr < 0) return hr;
                    if (v.vt == VT_I4) locale = v.lVal;
                    else if (v.vt == VT_I2) locale = v.iVal;
                    else if (v.vt == VT_UI4) locale = (LONG)v.ulVal;
                    tt_VariantClear(&v);
                }
                BSTR b = nullptr;
                HRESULT hr = GetDescription(locale, &b);
                if (hr >= 0) { if (res) { res->vt = VT_BSTR; res->bstrVal = b; } else tt_SysFreeString(b); }
                return hr;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI get_Id(BSTR *id) override
        {
            if (!id || !tt_mem_writable(id, sizeof(BSTR))) return E_POINTER;
            WCHAR *w = nullptr; HRESULT hr = p_->GetId(&w);
            if (hr < 0) return hr;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *id = b;
            return S_OK;
        }
        HRESULT WINAPI get_DataKey(IUnknown **k) override
        {
            if (!k || !tt_mem_writable(k, sizeof(void *))) return E_POINTER;
            *k = nullptr;
            auto *dk = new (std::nothrow) SpeechDataKeyObj(static_cast<ISpDataKey_ *>(p_));
            if (!dk) return E_OUTOFMEMORY;
            *k = static_cast<ISpeechDataKey_ *>(dk);
            return S_OK;
        }
        HRESULT WINAPI get_Category(IUnknown **c) override
        {
            if (!c || !tt_mem_writable(c, sizeof(void *))) return E_POINTER;
            *c = nullptr;
            std::u16string cid;
            pthread_mutex_lock(&p_->mu_);
            bool init = p_->initialized_;
            cid = p_->cat_id_;
            pthread_mutex_unlock(&p_->mu_);
            if (!init || cid.empty()) return SPERR_UNINITIALIZED_;
            auto *cat = new (std::nothrow) SpObjectTokenCategoryObj();
            if (!cat) return E_OUTOFMEMORY;
            HRESULT hr = cat->SetId(reinterpret_cast<const WCHAR *>(cid.c_str()), FALSE);
            if (hr >= 0) hr = cat->QueryInterface(IID_ISpeechObjectTokenCategory_, (void **)c);
            cat->Release();
            return hr;
        }
        HRESULT WINAPI GetDescription(LONG locale, BSTR *desc) override
        {
            if (!desc || !tt_mem_writable(desc, sizeof(BSTR))) return E_POINTER;
            WCHAR *w = nullptr;
            WORD langid = (WORD)(locale & 0xFFFFu);
            HRESULT hr = SPERR_NOT_FOUND_;
            if (langid != 0) {
                char buf[16];
                snprintf(buf, sizeof(buf), "%X", (unsigned)langid);
                std::u16string key = tt_utf8_to_u16(buf);
                hr = p_->GetStringValue(reinterpret_cast<const WCHAR *>(key.c_str()), &w);
            }
            if (hr < 0) {
                hr = p_->GetStringValue(nullptr, &w);
            }
            if (hr < 0 || !w) return SPERR_NOT_FOUND_;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *desc = b;
            return S_OK;
        }
        HRESULT WINAPI SetId(BSTR id, BSTR cat, VARIANT_BOOL create) override
        {
            return p_->SetId(cat, id, create ? TRUE : FALSE); /* SetId probes cat; empty == NULL */
        }
        HRESULT WINAPI GetAttribute(BSTR name, BSTR *val) override
        {
            if (!val || !tt_mem_writable(val, sizeof(BSTR))) return E_POINTER;
            ISpDataKey_ *attrs = nullptr;
            static const WCHAR kAttrs[] = { 'A','t','t','r','i','b','u','t','e','s',0 };
            HRESULT hr = p_->OpenKey(kAttrs, &attrs);
            if (hr < 0 || !attrs) return SPERR_NOT_FOUND_;
            WCHAR *w = nullptr;
            hr = attrs->GetStringValue(name, &w);
            attrs->Release();
            if (hr < 0 || !w) return SPERR_NOT_FOUND_;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *val = b;
            return S_OK;
        }
        HRESULT WINAPI CreateInstance(IUnknown *outer, DWORD ctx, IUnknown **obj) override
        {
            return p_->CreateInstance(outer, ctx ? ctx : 0x17u, IID_IUnknown, (void **)obj);
        }
        HRESULT WINAPI Remove(BSTR) override { return p_->Remove(nullptr); }
        HRESULT WINAPI GetStorageFileName(BSTR clsid, BSTR key, BSTR name, DWORD folder, BSTR *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
            *p = nullptr;
            GUID g{};
            (void)clsid;
            WCHAR *w = nullptr;
            HRESULT hr = p_->GetStorageFileName(g, key, name, folder, &w);
            if (hr < 0) return hr;
            BSTR b = tt_SysAllocString(w);
            tt_CoTaskMemFree(w);
            if (!b) return E_OUTOFMEMORY;
            *p = b;
            return S_OK;
        }
        HRESULT WINAPI RemoveStorageFileName(BSTR, BSTR, VARIANT_BOOL) override { return S_OK; }
        HRESULT WINAPI IsUISupported(const BSTR, const VARIANT *, IUnknown *, VARIANT_BOOL *s) override { if (!s || !tt_mem_writable(s, sizeof(VARIANT_BOOL))) return E_POINTER; *s = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI DisplayUI(LONG, BSTR, const BSTR, const VARIANT *, IUnknown *) override { return SPERR_NOT_FOUND_; }
        HRESULT WINAPI MatchesAttributes(BSTR attribs, VARIANT_BOOL *m) override
        {
            if (!m || !tt_mem_writable(m, sizeof(VARIANT_BOOL))) return E_POINTER;
            BOOL b = FALSE; HRESULT hr = p_->MatchesAttributes(attribs, &b);
            if (hr >= 0) *m = b ? VARIANT_TRUE : VARIANT_FALSE;
            return hr;
        }
    };
    SpeechTokenTearOff disp_{ this };

    static std::u16string infer_category_from_token_id(const std::u16string &tid)
    {
        static const char kTok[] = "\\tokens\\";
        if (tid.size() <= 8) return {};
        for (size_t i = 0; i + 8 <= tid.size(); i++) {
            bool eq = true;
            for (size_t j = 0; j < 8; j++) {
                char16_t c = tid[i + j];
                if (c >= 'A' && c <= 'Z') c += 32;
                if (c != (char16_t)(unsigned char)kTok[j]) { eq = false; break; }
            }
            if (eq && i > 0) return tid.substr(0, i);
        }
        return {};
    }
public:
    ~SpObjectTokenObj() { pthread_mutex_destroy(&mu_); }

    void init_synthetic_voice(const std::u16string &cid, const std::u16string &tid)
    {
        pthread_mutex_lock(&mu_);
        cat_id_ = cid;
        tok_id_ = tid;
        synthetic_ = true;
        initialized_ = true;
        pthread_mutex_unlock(&mu_);
        key_.reset_key(nullptr, false, sp_make_synthetic_voice_node());
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpDataKey_ || *riid == IID_ISpObjectToken_) {
            AddRef(); *out = static_cast<ISpObjectToken_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_ || *riid == IID_ISpeechObjectToken_) {
            AddRef(); *out = static_cast<ISpeechObjectToken_ *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpObjectToken_ *>(this), *riid, out);
    }
    HRESULT WINAPI SetData(const WCHAR *a, ULONG b, const BYTE *c) override { return key_.SetData(a, b, c); }
    HRESULT WINAPI GetData(const WCHAR *a, ULONG *b, BYTE *c) override { return key_.GetData(a, b, c); }
    HRESULT WINAPI SetStringValue(const WCHAR *a, const WCHAR *b) override { return key_.SetStringValue(a, b); }
    HRESULT WINAPI GetStringValue(const WCHAR *a, WCHAR **b) override { return key_.GetStringValue(a, b); }
    HRESULT WINAPI SetDWORD(const WCHAR *a, DWORD b) override { return key_.SetDWORD(a, b); }
    HRESULT WINAPI GetDWORD(const WCHAR *a, DWORD *b) override { return key_.GetDWORD(a, b); }
    HRESULT WINAPI OpenKey(const WCHAR *a, ISpDataKey_ **b) override { return key_.OpenKey(a, b); }
    HRESULT WINAPI CreateKey(const WCHAR *a, ISpDataKey_ **b) override { return key_.CreateKey(a, b); }
    HRESULT WINAPI DeleteKey(const WCHAR *a) override { return key_.DeleteKey(a); }
    HRESULT WINAPI DeleteValue(const WCHAR *a) override { return key_.DeleteValue(a); }
    HRESULT WINAPI EnumKeys(ULONG a, WCHAR **b) override { return key_.EnumKeys(a, b); }
    HRESULT WINAPI EnumValues(ULONG a, WCHAR **b) override { return key_.EnumValues(a, b); }

    HRESULT WINAPI SetId(const WCHAR *cat, const WCHAR *tok, BOOL fCreate) override
    {
        pthread_mutex_lock(&mu_);
        if (initialized_) { pthread_mutex_unlock(&mu_); return SPERR_ALREADY_INITIALIZED_; }
        pthread_mutex_unlock(&mu_);
        if (!tok) return E_POINTER;
        std::u16string c, t;
        if (!safe_read_wstr(cat, &c, true) || !safe_read_wstr(tok, &t, false) || t.empty()) return E_INVALIDARG;
        HANDLE root = nullptr; std::u16string sub;
        if (!sp_parse_reg_path(t, &root, &sub) || sub.empty()) return SPERR_NOT_FOUND_;
        HANDLE hk = nullptr;
        LONG err = fCreate
            ? sp_reg_create(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_ALL_ACCESS_, &hk)
            : sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_ALL_ACCESS_, &hk);
        if (err == 5 && !fCreate) {
            err = sp_reg_open(root, reinterpret_cast<const WCHAR *>(sub.c_str()), SP_KEY_READ_, &hk);
        }
        bool synth = false;
        bool synth_audioout = false;
        if (err != 0) {
            if (ascii_ieq(t, sp_default_voice_id())) {
                synth = true;
            } else if (ascii_ieq(t, sp_default_audioout_id())) {
                synth_audioout = true;
            } else {
                return (err == 2 || err == 3) ? SPERR_NOT_FOUND_ : sp_reg_err_to_hr(err);
            }
        }
        if (c.empty()) c = infer_category_from_token_id(t);
        pthread_mutex_lock(&mu_);
        if (initialized_) {
            pthread_mutex_unlock(&mu_);
            if (hk) sp_reg_close(hk);
            return SPERR_ALREADY_INITIALIZED_;
        }
        cat_id_ = std::move(c);
        tok_id_ = std::move(t);
        synthetic_ = synth;
        if (synth) key_.reset_key(nullptr, false, sp_make_synthetic_voice_node());
        else if (synth_audioout) key_.reset_key(nullptr, false, std::make_shared<SpDataKeyNode>());
        else key_.reset_key(hk, false);
        initialized_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetId(WCHAR **out) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::u16string t = tok_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        *out = nullptr;
        WCHAR *p = alloc_cotask_wstr(t);
        if (!p) return E_OUTOFMEMORY;
        *out = p;
        return S_OK;
    }
    HRESULT WINAPI GetCategory(ISpObjectTokenCategory_ **pp) override
    {
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        std::u16string c = cat_id_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        if (c.empty()) return pp ? SPERR_INVALID_REGISTRY_KEY_ : E_POINTER;
        if (!pp || !tt_mem_writable(pp, sizeof(ISpObjectTokenCategory_ *))) return E_POINTER;
        *pp = nullptr;
        auto *cat = new (std::nothrow) SpObjectTokenCategoryObj();
        if (!cat) return E_OUTOFMEMORY;
        HRESULT hr = cat->SetId(reinterpret_cast<const WCHAR *>(c.c_str()), FALSE);
        if (hr < 0) { cat->Release(); return hr; }
        *pp = cat;
        return S_OK;
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, DWORD dwClsContext, const GUID &riid, void **out) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID)) || !out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        bool synth = synthetic_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        GUID clsid{};
        if (synth) {
            clsid = CLSID_TTSEngineCom_;
        } else {
            static const WCHAR kClsid[] = { 'C','L','S','I','D',0 };
            WCHAR *clsid_w = nullptr;
            HRESULT hr = key_.GetStringValue(kClsid, &clsid_w);
            if (hr < 0 || !clsid_w) return SPERR_NOT_FOUND_;
            std::u16string cs;
            safe_read_wstr(clsid_w, &cs, true);
            tt_CoTaskMemFree(clsid_w);
            if (!sp_parse_guid_str(cs, &clsid)) return SPERR_NOT_FOUND_;
        }
        static void *ci_slot = nullptr;
        auto co_create = (HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **))
            tt_cached_builtin(&ci_slot, "ole32", "CoCreateInstance");
        void *obj = nullptr;
        HRESULT hr = co_create ? co_create(&clsid, outer, dwClsContext ? dwClsContext : 0x17u, &riid, &obj)
                               : tt_com_create(clsid, riid, &obj);
        if (hr < 0 || !obj) return hr < 0 ? hr : E_NOINTERFACE;
        IUnknown *unk = static_cast<IUnknown *>(obj);
        tt::CallRefs refs;
        hold_com_safe(refs, unk);
        if (ISpObjectWithToken_ *wt = qi_guest<ISpObjectWithToken_>(unk, IID_ISpObjectWithToken_, {3})) {
            hold_com_safe(refs, wt);
            HRESULT shr;
            { tt::AppCall app; shr = wt->SetObjectToken(static_cast<ISpObjectToken_ *>(this)); }
            refs.undo(wt);
            if (shr < 0) return shr;
        }
        refs.give(unk);
        *out = obj;
        return S_OK;
    }
    HRESULT WINAPI GetStorageFileName(const GUID &, const WCHAR *key, const WCHAR *name, ULONG, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(WCHAR *))) return E_POINTER;
        *out = nullptr;
        std::u16string ks, ns;
        if (!safe_read_wstr(key, &ks, false) || ks.empty()) return E_INVALIDARG;
        if (!safe_read_wstr(name, &ns, true)) return E_INVALIDARG;
        std::u16string path = u"C:\\Users\\Default\\AppData\\Local\\Microsoft\\Speech\\Files\\";
        path += ns.empty() ? ks : ns;
        WCHAR *res = alloc_cotask_wstr(path);
        if (!res) return E_OUTOFMEMORY;
        *out = res;
        return S_OK;
    }
    HRESULT WINAPI RemoveStorageFileName(const GUID &, const WCHAR *, BOOL) override { return S_OK; }
    HRESULT WINAPI Remove(const GUID *) override { return S_OK; }
    HRESULT WINAPI IsUISupported(const WCHAR *, void *, ULONG, IUnknown *, BOOL *sup) override
    {
        if (!sup || !tt_mem_writable(sup, sizeof(BOOL))) return E_POINTER;
        *sup = FALSE; return S_OK;
    }
    HRESULT WINAPI DisplayUI(HANDLE, const WCHAR *, const WCHAR *, void *, ULONG, IUnknown *) override { return SPERR_NOT_FOUND_; }
    HRESULT WINAPI MatchesAttributes(const WCHAR *pszAttribs, BOOL *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof(BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool init = initialized_;
        pthread_mutex_unlock(&mu_);
        if (!init) return SPERR_UNINITIALIZED_;
        std::u16string a;
        if (!safe_read_wstr(pszAttribs, &a, true)) return E_INVALIDARG;
        *m = sp_token_matches_attribs(static_cast<ISpObjectToken_ *>(this), a) ? TRUE : FALSE;
        return S_OK;
    }
};

static ISpObjectToken_ *sp_create_token_iface(const std::u16string &cat_id, const std::u16string &tok_id,
                                              bool synthetic_voice)
{
    auto *o = new (std::nothrow) SpObjectTokenObj();
    if (!o) return nullptr;
    if (synthetic_voice) {
        o->init_synthetic_voice(cat_id, tok_id);
        return static_cast<ISpObjectToken_ *>(o);
    }
    HRESULT hr = o->SetId(cat_id.empty() ? nullptr : reinterpret_cast<const WCHAR *>(cat_id.c_str()),
                          reinterpret_cast<const WCHAR *>(tok_id.c_str()), FALSE);
    if (hr < 0) { o->Release(); return nullptr; }
    return static_cast<ISpObjectToken_ *>(o);
}

class SpResourceManagerObj;
static pthread_mutex_t g_sp_rm_mu = PTHREAD_MUTEX_INITIALIZER;
static SpResourceManagerObj *g_sp_rm = nullptr;

class SpResourceManagerObj final : public tt::Com<SpResourceManagerObj, ISpResourceManager_> {
    LONG sref_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<GUID, ComBox<IUnknown>>> objs_;
public:
    ~SpResourceManagerObj() { pthread_mutex_destroy(&mu_); }

    void addref_locked() { ++sref_; }
    ULONG WINAPI AddRef() override
    {
        pthread_mutex_lock(&g_sp_rm_mu);
        ULONG r = (ULONG)(++sref_);
        pthread_mutex_unlock(&g_sp_rm_mu);
        return r;
    }
    ULONG WINAPI Release() override
    {
        pthread_mutex_lock(&g_sp_rm_mu);
        ULONG r = (ULONG)(--sref_);
        if (r == 0 && g_sp_rm == this) g_sp_rm = nullptr;
        pthread_mutex_unlock(&g_sp_rm_mu);
        if (r == 0) delete this;
        return r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IServiceProvider_ || *riid == IID_ISpResourceManager_) {
            AddRef(); *out = static_cast<ISpResourceManager_ *>(this); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpResourceManager_ *>(this), *riid, out);
    }
    HRESULT WINAPI QueryService(const GUID &svc, const GUID &riid, void **out) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(svc), sizeof(GUID)) || !tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_INVALIDARG;
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        GUID svc_id{};
        memcpy(&svc_id, tt_refiid_ptr(svc), sizeof(GUID));
        GUID req_iid{};
        memcpy(&req_iid, tt_refiid_ptr(riid), sizeof(GUID));
        ComBox<IUnknown> found;
        pthread_mutex_lock(&mu_);
        for (const auto &p : objs_) { if (p.first == svc_id) { found = p.second; break; } }
        pthread_mutex_unlock(&mu_);
        if (!found || !found->ptr) return (HRESULT)0x80040155; /* E_NOINTERFACE / service not found */
        tt::AppCall app;
        return found->ptr->QueryInterface(req_iid, out);
    }
    HRESULT WINAPI SetObject(const GUID &svc, IUnknown *unk) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(svc), sizeof(GUID))) return E_INVALIDARG;
        if (unk && !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        GUID svc_id{};
        memcpy(&svc_id, tt_refiid_ptr(svc), sizeof(GUID));
        if (unk) { tt::AppCall app; unk->AddRef(); }
        ComBox<IUnknown> nb = adopt_com(unk), old;
        pthread_mutex_lock(&mu_);
        for (auto it = objs_.begin(); it != objs_.end(); ++it) {
            if (it->first == svc_id) {
                old = std::move(it->second);
                if (nb) it->second = std::move(nb);
                else objs_.erase(it);
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
        }
        if (nb) objs_.emplace_back(svc_id, std::move(nb));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetObject(const GUID &svc, const GUID &clsid, const GUID &iid, BOOL, void **out) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(svc), sizeof(GUID)) || !tt_mem_readable(tt_refiid_ptr(clsid), sizeof(GUID)) || !tt_mem_readable(tt_refiid_ptr(iid), sizeof(GUID)))
            return E_INVALIDARG;
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        GUID svc_id{}, cls_id{}, req_iid{};
        memcpy(&svc_id, tt_refiid_ptr(svc), sizeof(GUID));
        memcpy(&cls_id, tt_refiid_ptr(clsid), sizeof(GUID));
        memcpy(&req_iid, tt_refiid_ptr(iid), sizeof(GUID));
        ComBox<IUnknown> found;
        pthread_mutex_lock(&mu_);
        for (const auto &p : objs_) { if (p.first == svc_id) { found = p.second; break; } }
        pthread_mutex_unlock(&mu_);
        if (found && found->ptr) { tt::AppCall app; return found->ptr->QueryInterface(req_iid, out); }
        GUID zero{};
        if (cls_id == zero) return SPERR_NOT_FOUND_;
        IUnknown *created = nullptr;
        HRESULT hr = tt_com_create(cls_id, IID_IUnknown, reinterpret_cast<void **>(&created));
        if (hr < 0 || !created) return hr < 0 ? hr : E_FAIL;
        tt::CallRefs refs;
        hold_com_safe(refs, created);
        { tt::AppCall app; hr = created->QueryInterface(req_iid, out); }
        if (hr >= 0) {
            refs.give(created);
            ComBox<IUnknown> nb = adopt_com(created), old;
            pthread_mutex_lock(&mu_);
            bool replaced = false;
            for (auto &p : objs_) {
                if (p.first == svc_id) { old = std::move(p.second); p.second = std::move(nb); replaced = true; break; }
            }
            if (!replaced) objs_.emplace_back(svc_id, std::move(nb));
            pthread_mutex_unlock(&mu_);
        }
        return hr;
    }
};

static constexpr size_t kMaxWfxCbSize = 65536;

static WAVEFORMATEX_ default_pcm_wfx()
{
    WAVEFORMATEX_ w{};
    w.wFormatTag = 1; /* WAVE_FORMAT_PCM */
    w.nChannels = 1;
    w.nSamplesPerSec = 22050;
    w.wBitsPerSample = 16;
    w.nBlockAlign = 2;
    w.nAvgBytesPerSec = 44100;
    w.cbSize = 0;
    return w;
}

static std::vector<uint8_t> default_pcm_wfx_blob()
{
    WAVEFORMATEX_ w = default_pcm_wfx();
    std::vector<uint8_t> blob(sizeof(WAVEFORMATEX_));
    memcpy(blob.data(), &w, sizeof(WAVEFORMATEX_));
    return blob;
}

static bool read_wfx_blob(const WAVEFORMATEX_ *w, std::vector<uint8_t> *out)
{
    if (!w || !tt_mem_readable(w, sizeof(WAVEFORMATEX_))) return false;
    if (w->cbSize > kMaxWfxCbSize) return false;
    size_t total = 0;
    if (!tt::checked_add(sizeof(WAVEFORMATEX_), (size_t)w->cbSize, &total)) return false;
    if (!tt_mem_readable(w, total)) return false;
    out->resize(total);
    memcpy(out->data(), w, total);
    return true;
}

static WAVEFORMATEX_ *alloc_wfx_blob(const std::vector<uint8_t> &blob)
{
    size_t sz = std::max(blob.size(), sizeof(WAVEFORMATEX_));
    WAVEFORMATEX_ *copy = (WAVEFORMATEX_ *)tt_CoTaskMemAlloc(sz);
    if (!copy) return nullptr;
    memset(copy, 0, sz);
    if (!blob.empty()) memcpy(copy, blob.data(), blob.size());
    return copy;
}

struct ISpeechAudioFormat_ : IDispatch {
    virtual HRESULT WINAPI get_Type(LONG *t) = 0;
    virtual HRESULT WINAPI put_Type(LONG t) = 0;
    virtual HRESULT WINAPI get_Guid(BSTR *g) = 0;
    virtual HRESULT WINAPI put_Guid(BSTR g) = 0;
    virtual HRESULT WINAPI GetWaveFormatEx(IUnknown **wf) = 0;
    virtual HRESULT WINAPI SetWaveFormatEx(IUnknown *wf) = 0;
};

class SpAudioFormatObj final : public tt::Com<SpAudioFormatObj, ISpeechAudioFormat_> {
    LONG type_ = 22; /* SAFT22kHz16BitMono */
    std::u16string guid_str_ = u"{C31ADBAE-527F-4FF5-A230-F62BB61FF70C}";
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<ISpeechAudioFormat_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_Type(LONG *t) override { if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER; *t = type_; return S_OK; }
    HRESULT WINAPI put_Type(LONG t) override { type_ = t; return S_OK; }
    HRESULT WINAPI get_Guid(BSTR *g) override { return copy_bstr_out(guid_str_, g); }
    HRESULT WINAPI put_Guid(BSTR g) override { std::u16string s; if (!safe_read_wstr(g, &s, false)) return E_INVALIDARG; guid_str_ = std::move(s); return S_OK; }
    HRESULT WINAPI GetWaveFormatEx(IUnknown **wf) override { if (!wf || !tt_mem_writable(wf, sizeof(void *))) return E_POINTER; *wf = nullptr; return S_FALSE; }
    HRESULT WINAPI SetWaveFormatEx(IUnknown *) override { return S_OK; }
};

class SpStreamObj final : public tt::LiveCom<SpStreamObj, ISpStream_> {
    enum class State { Uninitialized, Open, Closed };
    bool is_file_stream_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    State state_ = State::Uninitialized;
    std::vector<uint8_t> data_;
    size_t pos_ = 0;
    GUID fmt_id_ = SPDFID_WaveFormatEx_;
    std::vector<uint8_t> wfx_blob_ = default_pcm_wfx_blob();
    ComBox<IStream_> base_stream_;

    HRESULT snap_open_stream(ComBox<IStream_> *out_bs)
    {
        pthread_mutex_lock(&mu_);
        if (state_ == State::Uninitialized) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        if (state_ == State::Closed) { pthread_mutex_unlock(&mu_); return SPERR_STREAM_CLOSED_; }
        if (out_bs) *out_bs = base_stream_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    class SpeechFileTearOff final : public ISpeechFileStream_ {
        SpStreamObj *p_;
    public:
        explicit SpeechFileTearOff(SpStreamObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
        HRESULT WINAPI get_Format(IUnknown **f) override
        {
            if (!f || !tt_mem_writable(f, sizeof(void *))) return E_POINTER;
            auto *af = new (std::nothrow) SpAudioFormatObj();
            if (!af) { *f = nullptr; return E_OUTOFMEMORY; }
            *f = static_cast<IUnknown *>(af);
            return S_OK;
        }
        HRESULT WINAPI putref_Format(IUnknown *) override { return S_OK; }
        HRESULT WINAPI Read(VARIANT *buf, LONG, LONG *rd) override
        {
            if (buf && !tt_mem_writable(buf, sizeof(VARIANT))) return E_POINTER;
            if (rd && !tt_mem_writable(rd, sizeof(LONG))) return E_POINTER;
            if (buf) tt_VariantInit(buf);
            if (rd) *rd = 0;
            return S_OK;
        }
        HRESULT WINAPI Write(VARIANT, LONG *wr) override
        {
            if (wr && !tt_mem_writable(wr, sizeof(LONG))) return E_POINTER;
            if (wr) *wr = 0;
            return S_OK;
        }
        HRESULT WINAPI Seek(VARIANT, DWORD, VARIANT *pos) override
        {
            if (pos && !tt_mem_writable(pos, sizeof(VARIANT))) return E_POINTER;
            if (pos) { tt_VariantInit(pos); pos->vt = VT_I4; pos->lVal = 0; }
            return S_OK;
        }
        HRESULT WINAPI Open(BSTR filename, DWORD mode, VARIANT_BOOL) override
        {
            return p_->BindToFile(filename, mode, nullptr, nullptr, 0);
        }
        HRESULT WINAPI Close() override { return p_->Close(); }
    };

    SpeechFileTearOff file_disp_{ this };
public:
    explicit SpStreamObj(bool is_file) : is_file_stream_(is_file) {}
    ~SpStreamObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISequentialStream_ || *riid == IID_IStream_ ||
            *riid == IID_ISpStreamFormat_ || *riid == IID_ISpStream_) {
            AddRef(); *out = static_cast<ISpStream_ *>(this); return S_OK;
        }
        if (is_file_stream_ && (*riid == IID_IDispatch_ || *riid == IID_ISpeechBaseStream_ || *riid == IID_ISpeechFileStream_)) {
            AddRef(); *out = static_cast<ISpeechFileStream_ *>(&file_disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpStream_ *>(this), *riid, out);
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return STG_E_INVALIDPOINTER_;
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {3})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Read(pv, cb, pcbRead);
        }
        ULONG got = 0;
        std::vector<uint8_t> tmp;
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        if (pos_ < data_.size()) {
            size_t avail = data_.size() - pos_;
            got = (ULONG)std::min(avail, (size_t)cb);
            if (got > 0) tmp.assign(data_.begin() + (ptrdiff_t)pos_, data_.begin() + (ptrdiff_t)(pos_ + got));
            pos_ += got;
        }
        pthread_mutex_unlock(&mu_);
        if (got > 0) memcpy(pv, tmp.data(), got);
        if (pcbRead) *pcbRead = got;
        return (got == cb) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
        if (cb > 0 && (!pv || !tt_mem_readable(pv, cb))) return STG_E_INVALIDPOINTER_;
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {4})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Write(pv, cb, pcbWritten);
        }
        if (cb > kMaxStreamBytes) return E_OUTOFMEMORY;
        std::vector<uint8_t> tmp;
        if (cb > 0) tmp.assign((const uint8_t *)pv, (const uint8_t *)pv + cb);
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        size_t end_pos = 0;
        if (!tt::checked_add(pos_, (size_t)cb, &end_pos) || end_pos > kMaxStreamBytes) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        if (end_pos > data_.size()) data_.resize(end_pos, 0);
        if (cb > 0) memcpy(data_.data() + pos_, tmp.data(), cb);
        pos_ = end_pos;
        pthread_mutex_unlock(&mu_);
        if (pcbWritten) *pcbWritten = cb;
        return S_OK;
    }
    HRESULT WINAPI Seek(LONGLONG move, DWORD origin, ULONGLONG *new_pos) override
    {
        if (new_pos && !tt_mem_writable(new_pos, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {5})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Seek(move, origin, new_pos);
        }
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        int64_t base = 0;
        if (origin == 0) base = 0;
        else if (origin == 1) base = (int64_t)pos_;
        else if (origin == 2) base = (int64_t)data_.size();
        else { pthread_mutex_unlock(&mu_); return STG_E_INVALIDFUNCTION_; }
        int64_t target = 0;
        if (__builtin_add_overflow(base, (int64_t)move, &target) || target < 0 || (uint64_t)target > kMaxStreamBytes) {
            pthread_mutex_unlock(&mu_);
            return STG_E_SEEKERROR_;
        }
        pos_ = (size_t)target;
        pthread_mutex_unlock(&mu_);
        if (new_pos) *new_pos = (ULONGLONG)target;
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG sz) override
    {
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {6})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->SetSize(sz);
        }
        if (sz > kMaxStreamBytes) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        data_.resize((size_t)sz, 0);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, ULONGLONG cb, ULONGLONG *r, ULONGLONG *w) override
    {
        if (r && !tt_mem_writable(r, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        if (w && !tt_mem_writable(w, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        ComBox<IStream_> to;
        {
            auto dst_sp = SpStreamObj::acquire(dst);
            if (!dst_sp && dst && tt_mem_readable(dst, sizeof(void *))) {
                void *dst_vtbl = nullptr;
                memcpy(&dst_vtbl, dst, sizeof(void *));
                if (dst_vtbl == *(void **)static_cast<IStream_ *>(this)) return E_INVALIDARG;
            }
            if (dst_sp && bs && bs->ptr) {
                if (dst_sp->snap_open_stream(&to) >= 0 && to && to->ptr) dst = to->ptr;
            }
        }
        if (bs && bs->ptr) {
            /* the stream inside does not know the wrappers around itself: it gets the stream inside the target */
            ComBoxPin bs_pin(std::move(bs));
            ComBoxPin to_pin(std::move(to));
            if (!tt_probe_com_slots(bs_pin.ptr(), {7})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->CopyTo(dst, cb, r, w);
        }
        if (!dst || !tt_probe_com_slots(dst, {4})) return E_INVALIDARG;
        std::vector<uint8_t> chunk;
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        size_t avail = pos_ < data_.size() ? data_.size() - pos_ : 0;
        size_t take = (size_t)std::min<ULONGLONG>(cb, (ULONGLONG)avail);
        if (take > 0) { chunk.assign(data_.begin() + (ptrdiff_t)pos_, data_.begin() + (ptrdiff_t)(pos_ + take)); pos_ += take; }
        pthread_mutex_unlock(&mu_);
        ULONG wr = 0;
        HRESULT hr = S_OK;
        if (!chunk.empty()) { tt::AppCall app; hr = dst->Write(chunk.data(), (ULONG)chunk.size(), &wr); }
        if (r) *r = chunk.size();
        if (w) *w = wr;
        return hr;
    }
    HRESULT WINAPI Commit(DWORD fl) override
    {
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {8})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Commit(fl);
        }
        return S_OK;
    }
    HRESULT WINAPI Revert() override
    {
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {9})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Revert();
        }
        return E_NOTIMPL;
    }
    HRESULT WINAPI LockRegion(ULONGLONG off, ULONGLONG cb, DWORD lt) override
    {
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {10})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->LockRegion(off, cb, lt);
        }
        return E_NOTIMPL;
    }
    HRESULT WINAPI UnlockRegion(ULONGLONG off, ULONGLONG cb, DWORD lt) override
    {
        ComBox<IStream_> bs;
        HRESULT st = snap_open_stream(&bs);
        if (st < 0) return st;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {11})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->UnlockRegion(off, cb, lt);
        }
        return E_NOTIMPL;
    }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD fl) override
    {
        if (!st || !tt_mem_writable(st, sizeof(STATSTG_))) return STG_E_INVALIDPOINTER_;
        ComBox<IStream_> bs;
        HRESULT shr = snap_open_stream(&bs);
        if (shr < 0) return shr;
        if (bs && bs->ptr) {
            ComBoxPin bs_pin(std::move(bs));
            if (!tt_probe_com_slots(bs_pin.ptr(), {12})) return E_INVALIDARG;
            tt::AppCall app;
            return bs_pin.ptr()->Stat(st, fl);
        }
        ULONGLONG sz = 0;
        pthread_mutex_lock(&mu_);
        if (state_ != State::Open) { State s = state_; pthread_mutex_unlock(&mu_); return s == State::Closed ? SPERR_STREAM_CLOSED_ : SPERR_UNINITIALIZED_; }
        sz = data_.size();
        pthread_mutex_unlock(&mu_);
        memset(st, 0, sizeof(*st));
        st->type = 2; /* STGTY_STREAM */
        st->cbSize = sz;
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **pp) override
    {
        if (pp && !tt_mem_writable(pp, sizeof(void *))) return STG_E_INVALIDPOINTER_;
        if (pp) *pp = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetFormat(GUID *fmt, WAVEFORMATEX_ **wave) override
    {
        if (!fmt || !tt_mem_writable(fmt, sizeof(GUID)) || !wave || !tt_mem_writable(wave, sizeof(WAVEFORMATEX_ *)))
            return E_POINTER;
        *wave = nullptr;
        GUID fid{};
        std::vector<uint8_t> blob;
        pthread_mutex_lock(&mu_);
        if (state_ == State::Uninitialized) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        if (state_ == State::Closed) { pthread_mutex_unlock(&mu_); return SPERR_STREAM_CLOSED_; }
        fid = fmt_id_;
        blob = wfx_blob_;
        pthread_mutex_unlock(&mu_);
        if (blob.empty()) {
            *fmt = fid;
            *wave = nullptr;
            return S_OK;
        }
        WAVEFORMATEX_ *copy = alloc_wfx_blob(blob);
        if (!copy) { *wave = nullptr; return E_OUTOFMEMORY; }
        *fmt = fid;
        *wave = copy;
        return S_OK;
    }
    HRESULT WINAPI SetBaseStream(IStream_ *s, const GUID &fmt, const WAVEFORMATEX_ *w) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(fmt), sizeof(GUID))) return E_INVALIDARG;
        GUID fid{};
        memcpy(&fid, tt_refiid_ptr(fmt), sizeof(GUID));
        pthread_mutex_lock(&mu_);
        if (state_ != State::Uninitialized) { pthread_mutex_unlock(&mu_); return SPERR_ALREADY_INITIALIZED_; }
        pthread_mutex_unlock(&mu_);
        if (!s || !tt_probe_com_slots(s, {})) return E_INVALIDARG;
        if (fid == SPDFID_WaveFormatEx_ && !w) return E_INVALIDARG;
        std::vector<uint8_t> blob;
        if (w && !read_wfx_blob(w, &blob)) return E_INVALIDARG;
        { tt::AppCall app; s->AddRef(); }
        ComBox<IStream_> nb = adopt_com(s), drop;
        if (!nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        if (state_ != State::Uninitialized) {
            drop = std::move(nb);
            pthread_mutex_unlock(&mu_);
            return SPERR_ALREADY_INITIALIZED_;
        }
        base_stream_ = std::move(nb);
        fmt_id_ = fid;
        wfx_blob_ = std::move(blob);
        state_ = State::Open;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetBaseStream(IStream_ **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(IStream_ *))) return E_POINTER;
        ComBox<IStream_> b;
        HRESULT st = snap_open_stream(&b);
        if (st < 0) return st;
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *s = b_pin.ptr();
        return S_OK;
    }
    HRESULT WINAPI BindToFile(const WCHAR *filename, DWORD, const GUID *fmt, const WAVEFORMATEX_ *w, ULONGLONG) override
    {
        std::u16string p; if (!safe_read_wstr(filename, &p, false) || p.empty()) return E_INVALIDARG;
        if (fmt && !tt_mem_readable(fmt, sizeof(GUID))) return E_INVALIDARG;
        GUID fid = SPDFID_WaveFormatEx_;
        if (fmt) memcpy(&fid, fmt, sizeof(GUID));
        std::vector<uint8_t> blob;
        if (w && !read_wfx_blob(w, &blob)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (state_ == State::Open || (!is_file_stream_ && state_ == State::Closed)) {
            pthread_mutex_unlock(&mu_);
            return SPERR_ALREADY_INITIALIZED_;
        }
        fmt_id_ = fid;
        if (w) wfx_blob_ = std::move(blob);
        else if (fid == SPDFID_WaveFormatEx_) wfx_blob_ = default_pcm_wfx_blob();
        else wfx_blob_.clear();
        data_.clear(); pos_ = 0;
        state_ = State::Open;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        ComBox<IStream_> old;
        pthread_mutex_lock(&mu_);
        if (state_ == State::Uninitialized) { pthread_mutex_unlock(&mu_); return SPERR_UNINITIALIZED_; }
        if (state_ == State::Closed) { pthread_mutex_unlock(&mu_); return SPERR_STREAM_CLOSED_; }
        old = std::move(base_stream_);
        pos_ = 0;
        state_ = State::Closed;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

class SpMMAudioObj final : public tt::Com<SpMMAudioObj, ISpMMSysAudio_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    bool is_in_ = false;
    bool closing_ = false;
    bool timer_started_ = false;
    pthread_t timer_th_{};
    HANDLE event_ = nullptr;
    tt::Ref event_obj_;
    uint64_t play_end_ms_ = 0;
    GUID fmt_id_ = SPDFID_WaveFormatEx_;
    std::vector<uint8_t> wfx_blob_ = default_pcm_wfx_blob();
    SPAUDIOBUFFERINFO_ buf_info_ = { 50, 500, 0 };
    DWORD state_ = 0;
    ULONG vol_ = 10000;
    ULONG notify_sz_ = 4096;
    UINT dev_id_ = (UINT)-1;
    UINT line_id_ = 0;
    ULONGLONG interest_ = 0;
    ULONGLONG queued_interest_ = 0;
    ComBox<ISpObjectToken_> token_;

    static uint64_t mono_ms()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    }
    HANDLE ensure_event()
    {
        pthread_mutex_lock(&mu_);
        HANDLE ev = event_;
        pthread_mutex_unlock(&mu_);
        if (ev) return ev;
        typedef HANDLE (WINAPI *ce_fn)(void *, BOOL, BOOL, const WCHAR *);
        auto fn = lookup_fn<ce_fn>("kernel32", "CreateEventW");
        HANDLE created = fn ? fn(nullptr, TRUE, TRUE, nullptr) : nullptr;
        if (!created) return nullptr;
        tt::Ref obj = tt::handle(created, TT_OBJ_EVENT);
        HANDLE drop = nullptr;
        pthread_mutex_lock(&mu_);
        if (!event_) {
            event_ = created;
            event_obj_ = std::move(obj);
            ev = event_;
        } else {
            ev = event_;
            drop = created;
        }
        pthread_mutex_unlock(&mu_);
        if (drop) {
            typedef BOOL (WINAPI *ch_fn)(HANDLE);
            if (auto ch = lookup_fn<ch_fn>("kernel32", "CloseHandle")) ch(drop);
        }
        return ev;
    }
    static void *timer_main(void *arg)
    {
        auto *self = static_cast<SpMMAudioObj *>(arg);
        pthread_mutex_lock(&self->mu_);
        while (!self->closing_ && !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
            if (self->play_end_ms_ == 0) {
                pthread_cond_wait(&self->cv_, &self->mu_);
                continue;
            }
            uint64_t now = mono_ms();
            if (now >= self->play_end_ms_) {
                self->play_end_ms_ = 0;
                /* TEB-free leaf kernel-object signal: safe even if guest closed EventHandle(),
                 * and serialized under mu_ against concurrent Write() resets. */
                if (self->event_obj_) tt_event_set(self->event_obj_.get());
                continue;
            }
            uint64_t rem = self->play_end_ms_ - now;
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_sec += (time_t)(rem / 1000ULL);
            ts.tv_nsec += (long)((rem % 1000ULL) * 1000000ULL);
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_clockwait(&self->cv_, &self->mu_, CLOCK_MONOTONIC, &ts);
        }
        pthread_mutex_unlock(&self->mu_);
        return nullptr;
    }

    class EvSrcTearOff final : public ISpEventSource_ {
        SpMMAudioObj *p_;
    public:
        explicit EvSrcTearOff(SpMMAudioObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI SetNotifySink(IUnknown *) override { return S_OK; }
        HRESULT WINAPI SetNotifyWindowMessage(HANDLE, UINT, WPARAM, LPARAM) override { return S_OK; }
        HRESULT WINAPI SetNotifyCallbackFunction(void *, WPARAM, LPARAM) override { return S_OK; }
        HRESULT WINAPI SetNotifyCallbackInterface(IUnknown *, WPARAM, LPARAM) override { return S_OK; }
        HRESULT WINAPI SetNotifyWin32Event() override { return S_OK; }
        HRESULT WINAPI WaitForNotifyEvent(DWORD) override { return S_OK; }
        HANDLE  WINAPI GetNotifyEventHandle() override { return nullptr; }
        HRESULT WINAPI SetInterest(ULONGLONG ev, ULONGLONG q) override
        {
            pthread_mutex_lock(&p_->mu_); p_->interest_ = ev; p_->queued_interest_ = q; pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetEvents(ULONG, void *, ULONG *fetched) override
        {
            if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
            if (fetched) *fetched = 0;
            return S_FALSE;
        }
        HRESULT WINAPI GetInfo(SPEVENTSOURCEINFO_ *info) override
        {
            if (!info || !tt_mem_writable(info, sizeof(SPEVENTSOURCEINFO_))) return E_POINTER;
            ULONGLONG ev = 0, q = 0;
            pthread_mutex_lock(&p_->mu_);
            ev = p_->interest_;
            q = p_->queued_interest_;
            pthread_mutex_unlock(&p_->mu_);
            info->ullEventInterest = ev;
            info->ullQueuedInterest = q;
            info->ulCount = 0;
            return S_OK;
        }
    };

    class EvSinkTearOff final : public ISpEventSink_ {
        SpMMAudioObj *p_;
    public:
        explicit EvSinkTearOff(SpMMAudioObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI AddEvents(const void *, ULONG) override { return S_OK; }
        HRESULT WINAPI GetEventInterest(ULONGLONG *i) override
        {
            if (!i || !tt_mem_writable(i, sizeof(ULONGLONG))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_); ULONGLONG ev = p_->interest_; pthread_mutex_unlock(&p_->mu_);
            *i = ev;
            return S_OK;
        }
    };

    class WithTokTearOff final : public ISpObjectWithToken_ {
        SpMMAudioObj *p_;
    public:
        explicit WithTokTearOff(SpMMAudioObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI SetObjectToken(ISpObjectToken_ *tok) override
        {
            if (tok && !tt_probe_com_iface(tok, 3, true)) return E_INVALIDARG;
            if (tok) { tt::AppCall app; tok->AddRef(); }
            ComBox<ISpObjectToken_> nb = adopt_com(tok), old;
            pthread_mutex_lock(&p_->mu_); old = std::move(p_->token_); p_->token_ = std::move(nb); pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetObjectToken(ISpObjectToken_ **tok) override
        {
            if (!tok || !tt_mem_writable(tok, sizeof(ISpObjectToken_ *))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_); ComBox<ISpObjectToken_> b = p_->token_; pthread_mutex_unlock(&p_->mu_);
            ComBoxPin b_pin(std::move(b));
            if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
            *tok = b_pin.ptr();
            return b_pin ? S_OK : S_FALSE;
        }
    };

    EvSrcTearOff ev_src_{ this };
    EvSinkTearOff ev_sink_{ this };
    WithTokTearOff with_tok_{ this };
    P4NullDispatchTearOff<SpMMAudioObj> disp_{ this };
public:
    explicit SpMMAudioObj(bool is_in = false) : is_in_(is_in) {}
    ~SpMMAudioObj()
    {
        pthread_mutex_lock(&mu_);
        closing_ = true;
        bool joined = timer_started_;
        HANDLE ev = event_;
        event_ = nullptr;
        pthread_cond_signal(&cv_);
        pthread_mutex_unlock(&mu_);
        if (joined) pthread_join(timer_th_, nullptr);
        if (ev) {
            /* Only close if the slot still refers to our event (guest may have closed/reused it). */
            tt::Ref cur = tt::handle(ev, TT_OBJ_EVENT);
            if (cur && cur.get() == event_obj_.get()) {
                cur = tt::Ref();
                typedef BOOL (WINAPI *ch_fn)(HANDLE);
                if (auto fn = lookup_fn<ch_fn>("kernel32", "CloseHandle")) fn(ev);
            }
        }
        event_obj_ = tt::Ref();
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISequentialStream_ || *riid == IID_IStream_ ||
            *riid == IID_ISpStreamFormat_ || *riid == IID_ISpAudio_ || *riid == IID_ISpMMSysAudio_) {
            AddRef(); *out = static_cast<ISpMMSysAudio_ *>(this); return S_OK;
        }
        if (*riid == IID_ISpNotifySource_ || *riid == IID_ISpEventSource_) {
            AddRef(); *out = static_cast<ISpEventSource_ *>(&ev_src_); return S_OK;
        }
        if (*riid == IID_ISpEventSink_) {
            AddRef(); *out = static_cast<ISpEventSink_ *>(&ev_sink_); return S_OK;
        }
        if (*riid == IID_ISpObjectWithToken_) {
            AddRef(); *out = static_cast<ISpObjectWithToken_ *>(&with_tok_); return S_OK;
        }
        if (*riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<IDispatch *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpMMSysAudio_ *>(this), *riid, out);
    }
    HRESULT WINAPI Read(void *, ULONG, ULONG *r) override
    {
        if (r && !tt_mem_writable(r, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
        if (r) *r = 0;
        return is_in_ ? S_OK : STG_E_ACCESSDENIED_;
    }
    HRESULT WINAPI Write(const void *, ULONG cb, ULONG *w) override
    {
        if (w && !tt_mem_writable(w, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
        pthread_mutex_lock(&mu_);
        if (state_ != 3 /* SPAS_RUN */) {
            pthread_mutex_unlock(&mu_);
            if (w) *w = 0;
            return SP_AUDIO_STOPPED_;
        }
        uint32_t avg = 0;
        if (wfx_blob_.size() >= 12) memcpy(&avg, wfx_blob_.data() + 8, sizeof(avg));
        uint64_t dur_ms = (avg > 0 && cb > 0) ? (((uint64_t)cb * 1000ULL + avg - 1) / avg) : 0;
        if (dur_ms > 60000) dur_ms = 60000;
        if (dur_ms > 0) {
            if (!event_) {
                pthread_mutex_unlock(&mu_);
                ensure_event();
                pthread_mutex_lock(&mu_);
                if (state_ != 3 /* SPAS_RUN */ || closing_) {
                    pthread_mutex_unlock(&mu_);
                    if (w) *w = 0;
                    return SP_AUDIO_STOPPED_;
                }
            }
            if (!timer_started_ && !closing_) {
                if (pthread_create(&timer_th_, nullptr, timer_main, this) == 0) timer_started_ = true;
            }
            if (timer_started_) {
                uint64_t now = mono_ms();
                play_end_ms_ = (play_end_ms_ > now ? play_end_ms_ : now) + dur_ms;
                if (event_obj_) tt_event_reset(event_obj_.get());
                pthread_cond_signal(&cv_);
            }
        }
        pthread_mutex_unlock(&mu_);
        if (w) *w = cb;
        return S_OK;
    }
    HRESULT WINAPI Seek(LONGLONG, DWORD, ULONGLONG *p) override
    {
        if (p && !tt_mem_writable(p, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        if (p) *p = 0;
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG) override { return S_OK; }
    HRESULT WINAPI CopyTo(IStream_ *, ULONGLONG, ULONGLONG *r, ULONGLONG *w) override
    {
        if (r && !tt_mem_writable(r, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        if (w && !tt_mem_writable(w, sizeof(ULONGLONG))) return STG_E_INVALIDPOINTER_;
        if (r) *r = 0;
        if (w) *w = 0;
        return is_in_ ? E_NOTIMPL : STG_E_ACCESSDENIED_;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override { if (!st || !tt_mem_writable(st, sizeof(STATSTG_))) return STG_E_INVALIDPOINTER_; memset(st, 0, sizeof(*st)); st->type = 2; return S_OK; }
    HRESULT WINAPI Clone(IStream_ **pp) override
    {
        if (pp && !tt_mem_writable(pp, sizeof(void *))) return STG_E_INVALIDPOINTER_;
        if (pp) *pp = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetFormat(GUID *fmt, WAVEFORMATEX_ **wave) override
    {
        if (!fmt || !tt_mem_writable(fmt, sizeof(GUID)) || !wave || !tt_mem_writable(wave, sizeof(WAVEFORMATEX_ *))) return E_POINTER;
        GUID fid{};
        std::vector<uint8_t> blob;
        pthread_mutex_lock(&mu_); fid = fmt_id_; blob = wfx_blob_; pthread_mutex_unlock(&mu_);
        WAVEFORMATEX_ *c = alloc_wfx_blob(blob);
        if (!c) { *wave = nullptr; return E_OUTOFMEMORY; }
        *fmt = fid;
        *wave = c; return S_OK;
    }
    HRESULT WINAPI SetState(DWORD s, ULONGLONG) override
    {
        if (s == 3 /* SPAS_RUN */) ensure_event();
        pthread_mutex_lock(&mu_);
        state_ = s;
        if (s == 0 /* SPAS_CLOSED */ || s == 1 /* SPAS_STOP */) {
            play_end_ms_ = 0;
            if (event_obj_) tt_event_set(event_obj_.get());
            pthread_cond_signal(&cv_);
        } else if (s == 3 /* SPAS_RUN */) {
            play_end_ms_ = 0;
            if (event_obj_) tt_event_set(event_obj_.get());
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetFormat(const GUID &g, const WAVEFORMATEX_ *w) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(g), sizeof(GUID))) return E_INVALIDARG;
        GUID fid{};
        memcpy(&fid, tt_refiid_ptr(g), sizeof(GUID));
        std::vector<uint8_t> blob;
        if (!read_wfx_blob(w, &blob)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (state_ != 0 /* SPAS_CLOSED */) {
            bool same = (fid == fmt_id_) && (blob == wfx_blob_);
            pthread_mutex_unlock(&mu_);
            return same ? S_OK : SPERR_DEVICE_BUSY_;
        }
        fmt_id_ = fid;
        wfx_blob_ = std::move(blob);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetStatus(SPAUDIOSTATUS_ *st) override
    {
        if (!st || !tt_mem_writable(st, sizeof(SPAUDIOSTATUS_))) return E_POINTER;
        pthread_mutex_lock(&mu_); DWORD cur_state = state_; pthread_mutex_unlock(&mu_);
        memset(st, 0, sizeof(*st));
        st->State = cur_state;
        st->cbFreeBuffSpace = 65536;
        return S_OK;
    }
    HRESULT WINAPI SetBufferInfo(const SPAUDIOBUFFERINFO_ *b) override
    {
        if (!b || !tt_mem_readable(b, sizeof(SPAUDIOBUFFERINFO_))) return E_INVALIDARG;
        SPAUDIOBUFFERINFO_ bi{};
        memcpy(&bi, b, sizeof(bi));
        pthread_mutex_lock(&mu_); buf_info_ = bi; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI GetBufferInfo(SPAUDIOBUFFERINFO_ *b) override
    {
        if (!b || !tt_mem_writable(b, sizeof(SPAUDIOBUFFERINFO_))) return E_POINTER;
        pthread_mutex_lock(&mu_); SPAUDIOBUFFERINFO_ bi = buf_info_; pthread_mutex_unlock(&mu_);
        *b = bi;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultFormat(GUID *g, WAVEFORMATEX_ **w) override { return GetFormat(g, w); }
    HANDLE  WINAPI EventHandle() override
    {
        return ensure_event();
    }
    HRESULT WINAPI GetVolumeLevel(ULONG *l) override { if (!l || !tt_mem_writable(l, sizeof(ULONG))) return E_POINTER; pthread_mutex_lock(&mu_); ULONG v = vol_; pthread_mutex_unlock(&mu_); *l = v; return S_OK; }
    HRESULT WINAPI SetVolumeLevel(ULONG l) override { if (l > 10000) return E_INVALIDARG; pthread_mutex_lock(&mu_); vol_ = l; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetBufferNotifySize(ULONG *s) override { if (!s || !tt_mem_writable(s, sizeof(ULONG))) return E_POINTER; pthread_mutex_lock(&mu_); ULONG v = notify_sz_; pthread_mutex_unlock(&mu_); *s = v; return S_OK; }
    HRESULT WINAPI SetBufferNotifySize(ULONG s) override { pthread_mutex_lock(&mu_); notify_sz_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetDeviceId(UINT *id) override { if (!id || !tt_mem_writable(id, sizeof(UINT))) return E_POINTER; pthread_mutex_lock(&mu_); UINT v = dev_id_; pthread_mutex_unlock(&mu_); *id = v; return S_OK; }
    HRESULT WINAPI SetDeviceId(UINT id) override
    {
        if (id != (UINT)-1) {
            typedef UINT (WINAPI *nd_fn)();
            if (auto fn = lookup_fn<nd_fn>("winmm", is_in_ ? "waveInGetNumDevs" : "waveOutGetNumDevs")) {
                if (id >= fn()) return E_INVALIDARG;
            }
        }
        pthread_mutex_lock(&mu_);
        if (state_ != 0 /* SPAS_CLOSED */) {
            bool same = (id == dev_id_);
            pthread_mutex_unlock(&mu_);
            return same ? S_OK : SPERR_DEVICE_BUSY_;
        }
        dev_id_ = id;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetMMHandle(void **h) override { if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER; *h = nullptr; return E_FAIL; }
    HRESULT WINAPI GetLineId(UINT *id) override { if (!id || !tt_mem_writable(id, sizeof(UINT))) return E_POINTER; pthread_mutex_lock(&mu_); UINT v = line_id_; pthread_mutex_unlock(&mu_); *id = v; return S_OK; }
    HRESULT WINAPI SetLineId(UINT id) override { pthread_mutex_lock(&mu_); line_id_ = id; pthread_mutex_unlock(&mu_); return S_OK; }
};

class SpTTSEngineSiteObj final : public tt::Com<SpTTSEngineSiteObj, ISpTTSEngineSite_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD actions_ = 0xCu; /* SPVES_CONTINUE | SPVES_RATE | SPVES_VOLUME */
    LONG rate_ = 0;
    USHORT volume_ = 100;
    ComBox<ISpStreamFormat_> stream_;
    std::shared_ptr<int> cancel_;
    DWORD in_rate_ = 22050;
    DWORD out_rate_ = 22050;
    DWORD in_bps_ = 44100;
    bool resample_pcm16_ = false;
    bool pace_audio_ = false;
    double src_pos_ = 0.0;
    int64_t total_in_samples_ = 0;
    int16_t last_sample_ = 0;
public:
    SpTTSEngineSiteObj(LONG rate, USHORT vol, ComBox<ISpStreamFormat_> stm,
                       std::shared_ptr<int> cancel, DWORD in_rate, DWORD out_rate,
                       DWORD in_bps, bool resample_pcm16, bool pace_audio)
        : rate_(rate), volume_(vol), stream_(std::move(stm)), cancel_(std::move(cancel)),
          in_rate_(in_rate ? in_rate : 22050), out_rate_(out_rate ? out_rate : 22050),
          in_bps_(in_bps ? in_bps : 44100), resample_pcm16_(resample_pcm16), pace_audio_(pace_audio) {}
    ~SpTTSEngineSiteObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpEventSink_ || *riid == IID_ISpTTSEngineSite_) {
            AddRef(); *out = static_cast<ISpTTSEngineSite_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI AddEvents(const void *, ULONG) override { return S_OK; }
    HRESULT WINAPI GetEventInterest(ULONGLONG *ev) override
    {
        if (!ev || !tt_mem_writable(ev, sizeof(ULONGLONG))) return E_POINTER;
        *ev = 0;
        return S_OK;
    }
    DWORD WINAPI GetActions() override
    {
        if (cancel_ && __atomic_load_n(cancel_.get(), __ATOMIC_ACQUIRE))
            return 1u; /* SPVES_ABORT */
        pthread_mutex_lock(&mu_);
        DWORD a = actions_;
        pthread_mutex_unlock(&mu_);
        return a;
    }
    HRESULT WINAPI Write(const void *buf, ULONG cb, ULONG *written) override
    {
        if (written && !tt_mem_writable(written, sizeof(ULONG))) return E_POINTER;
        if (cb > 0 && (!buf || !tt_mem_readable(buf, cb))) return E_INVALIDARG;
        if (cancel_ && __atomic_load_n(cancel_.get(), __ATOMIC_ACQUIRE)) {
            if (written) *written = 0;
            return S_OK;
        }
        if (stream_ && stream_->ptr) {
            if (resample_pcm16_) {
                if (cb < 2) { if (written) *written = cb; return S_OK; }
                const int16_t *in = (const int16_t *)buf;
                int64_t n_in = (int64_t)(cb / 2);
                double step = (double)in_rate_ / (double)out_rate_;
                size_t est = (size_t)((double)n_in / step) + 4;
                if (est > 16u * 1024u * 1024u) return E_OUTOFMEMORY;
                std::vector<int16_t> out_pcm;
                out_pcm.reserve(est);
                int64_t base = total_in_samples_;
                int64_t end_idx = base + n_in;
                while (src_pos_ + 1.0 <= (double)end_idx) {
                    int64_t idx = (int64_t)floor(src_pos_);
                    double frac = src_pos_ - (double)idx;
                    int16_t s0 = (idx < base) ? last_sample_ : in[idx - base];
                    int64_t idx1 = idx + 1;
                    int16_t s1 = (idx1 < end_idx) ? ((idx1 < base) ? last_sample_ : in[idx1 - base]) : s0;
                    double v = (double)s0 + ((double)s1 - (double)s0) * frac;
                    int iv = (int)lround(v);
                    if (iv < -32768) iv = -32768;
                    if (iv > 32767) iv = 32767;
                    out_pcm.push_back((int16_t)iv);
                    src_pos_ += step;
                }
                last_sample_ = in[n_in - 1];
                total_in_samples_ = end_idx;
                if (!out_pcm.empty()) {
                    ULONG w = 0;
                    HRESULT hr;
                    { tt::AppCall app; hr = stream_->ptr->Write(out_pcm.data(), (ULONG)(out_pcm.size() * sizeof(int16_t)), &w); }
                    if (hr < 0) { if (written) *written = 0; return hr; }
                }
                if (!pace_audio_) {
                    if (written) *written = cb;
                    return S_OK;
                }
            } else {
                ULONG w = 0;
                HRESULT hr;
                { tt::AppCall app; hr = stream_->ptr->Write(buf, cb, &w); }
                if (hr < 0) { if (written) *written = w; return hr; }
                if (!pace_audio_) {
                    if (written) *written = w;
                    return hr;
                }
            }
        }
        if (pace_audio_ && cb > 0 && in_bps_ > 0) {
            uint64_t ms = ((uint64_t)cb * 1000ull) / (uint64_t)in_bps_;
            if (ms > 10000ull) ms = 10000ull;
            uint64_t slept = 0;
            while (slept < ms) {
                if (cancel_ && __atomic_load_n(cancel_.get(), __ATOMIC_ACQUIRE)) break;
                uint64_t step_ms = (ms - slept > 10ull) ? 10ull : (ms - slept);
                struct timespec ts{ (time_t)(step_ms / 1000ull), (long)((step_ms % 1000ull) * 1000000ull) };
                nanosleep(&ts, nullptr);
                slept += step_ms;
            }
        }
        if (written) *written = cb;
        return S_OK;
    }
    HRESULT WINAPI GetRate(LONG *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        LONG v = rate_;
        actions_ &= ~4u; /* clear SPVES_RATE */
        pthread_mutex_unlock(&mu_);
        *r = v;
        return S_OK;
    }
    HRESULT WINAPI GetVolume(USHORT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(USHORT))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        USHORT val = volume_;
        actions_ &= ~8u; /* clear SPVES_VOLUME */
        pthread_mutex_unlock(&mu_);
        *v = val;
        return S_OK;
    }
    HRESULT WINAPI GetSkipInfo(DWORD *t, LONG *n) override
    {
        if (t && tt_mem_writable(t, sizeof(DWORD))) *t = 1;
        if (n && tt_mem_writable(n, sizeof(LONG))) *n = 0;
        return S_OK;
    }
    HRESULT WINAPI CompleteSkip(LONG) override { return S_OK; }
};

static std::string sp_u16_to_ascii_lower(const std::u16string &s)
{
    std::string out;
    out.reserve(s.size());
    for (char16_t c : s) {
        if (c >= 'A' && c <= 'Z') out.push_back((char)(c + 32));
        else if (c < 128) out.push_back((char)c);
        else out.push_back('?');
    }
    return out;
}

static WORD sp_lang_from_ssml(const std::u16string &lang)
{
    std::string l = sp_u16_to_ascii_lower(sp_trim(lang));
    if (l.rfind("en-us", 0) == 0 || l == "en") return 0x0409;
    if (l.rfind("en-gb", 0) == 0) return 0x0809;
    if (l.rfind("de", 0) == 0) return 0x0407;
    if (l.rfind("fr", 0) == 0) return 0x040C;
    return 0x0409;
}

static void sp_apply_prosody_rate(const std::u16string &val, SPVSTATE_ *st)
{
    std::string v = sp_u16_to_ascii_lower(sp_trim(val));
    if (v.empty()) return;
    if (v == "x-slow") { st->RateAdj = -9; return; }
    if (v == "slow")   { st->RateAdj = -4; return; }
    if (v == "medium" || v == "default") { st->RateAdj = 0; return; }
    if (v == "fast")   { st->RateAdj = 4; return; }
    if (v == "x-fast") { st->RateAdj = 9; return; }
    bool pct = (!v.empty() && v.back() == '%');
    if (pct) v.pop_back();
    char *end = nullptr;
    double num = strtod(v.c_str(), &end);
    if (!end || end == v.c_str() || !isfinite(num)) return;
    double mult = pct ? (1.0 + num / 100.0) : num;
    if (!pct && num < 0.0) return; /* negative absolute rates ignored */
    if (mult <= 0.01) { st->RateAdj = -10; return; }
    st->RateAdj = (LONG)lround(std::clamp(10.0 * log(mult) / log(3.0), -1000000.0, 1000000.0));
}

static void sp_apply_prosody_volume(const std::u16string &val, SPVSTATE_ *st)
{
    std::string v = sp_u16_to_ascii_lower(sp_trim(val));
    if (v.empty()) return;
    if (v == "silent") { st->Volume = 0; return; }
    if (v == "x-soft") { st->Volume = 20; return; }
    if (v == "soft")   { st->Volume = 40; return; }
    if (v == "medium" || v == "default") { st->Volume = 60; return; }
    if (v == "loud")   { st->Volume = 80; return; }
    if (v == "x-loud") { st->Volume = 100; return; }
    bool pct = (!v.empty() && v.back() == '%');
    bool rel_sign = (!v.empty() && (v[0] == '+' || v[0] == '-'));
    if (pct) v.pop_back();
    char *end = nullptr;
    double num = strtod(v.c_str(), &end);
    if (!end || end == v.c_str() || !isfinite(num)) return;
    double cur = (double)st->Volume;
    double nv = cur;
    if (pct) {
        nv = cur * (1.0 + num / 100.0);
    } else if (rel_sign) {
        nv = cur + num;
    } else {
        nv = num;
    }
    st->Volume = (ULONG)lround(std::clamp(nv, 0.0, 100.0)); /* clamp first: nv may be huge */
}

static void sp_apply_prosody_pitch(const std::u16string &val, SPVSTATE_ *st)
{
    std::string v = sp_u16_to_ascii_lower(sp_trim(val));
    if (v.empty()) return;
    if (v == "x-low")  { st->PitchAdj.MiddleAdj = -9; return; }
    if (v == "low")    { st->PitchAdj.MiddleAdj = -4; return; }
    if (v == "medium" || v == "default") { st->PitchAdj.MiddleAdj = 0; return; }
    if (v == "high")   { st->PitchAdj.MiddleAdj = 4; return; }
    if (v == "x-high") { st->PitchAdj.MiddleAdj = 9; return; }
    if (v.size() >= 2 && v.compare(v.size() - 2, 2, "hz") == 0) return;
    if (v.back() == '%') {
        v.pop_back();
        char *end = nullptr;
        double num = strtod(v.c_str(), &end);
        if (!end || end == v.c_str() || !isfinite(num)) return;
        double mult = 1.0 + num / 100.0;
        if (num <= -99.0 || mult <= 0.01) { st->PitchAdj.MiddleAdj = -10; return; }
        double adj = (double)st->PitchAdj.MiddleAdj + 24.0 * log2(mult);
        st->PitchAdj.MiddleAdj = (LONG)lround(std::clamp(adj, -1000000.0, 1000000.0));
    }
}

struct SpParsedFrags {
    std::vector<SPVTEXTFRAG_> frags;
    void link()
    {
        for (size_t i = 0; i < frags.size(); i++) {
            frags[i].pNext = (i + 1 < frags.size()) ? &frags[i + 1] : nullptr;
        }
    }
};

static HRESULT sp_parse_ssml_or_text(const std::u16string &src, DWORD dwFlags, SpParsedFrags *out)
{
    static constexpr DWORD SPF_IS_XML_     = 1u << 3;
    static constexpr DWORD SPF_IS_NOT_XML_ = 1u << 4;
    static constexpr DWORD SPF_PARSE_SSML_ = 1u << 8;

    auto is_ws = [](char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    size_t pos = 0;
    while (pos < src.size() && is_ws(src[pos])) pos++;
    bool looks_xml = (pos < src.size() && src[pos] == '<');
    bool want_ssml = ((dwFlags & SPF_IS_NOT_XML_) == 0) &&
                     ((dwFlags & SPF_PARSE_SSML_) != 0 || ((dwFlags & SPF_IS_XML_) != 0 && looks_xml) || looks_xml);

    SPVSTATE_ base{};
    base.eAction = 0; /* SPVA_Speak */
    base.LangID = 0x0409;
    base.Volume = 100;

    if (!want_ssml) {
        SPVTEXTFRAG_ f{};
        f.State = base;
        f.pTextStart = reinterpret_cast<const WCHAR *>(src.c_str());
        f.ulTextLen = (ULONG)src.size();
        f.ulTextSrcOffset = 0;
        out->frags.push_back(f);
        out->link();
        return S_OK;
    }

    /* Skip XML declaration <?xml ...?> and comments before root tag */
    while (pos < src.size()) {
        while (pos < src.size() && is_ws(src[pos])) pos++;
        if (pos + 2 <= src.size() && src[pos] == '<' && src[pos + 1] == '?') {
            size_t end = src.find(u"?>", pos + 2);
            if (end == std::u16string::npos) return SPERR_UNSUPPORTED_FORMAT_;
            pos = end + 2;
        } else if (pos + 4 <= src.size() && src.compare(pos, 4, u"<!--") == 0) {
            size_t end = src.find(u"-->", pos + 4);
            if (end == std::u16string::npos) return SPERR_UNSUPPORTED_FORMAT_;
            pos = end + 3;
        } else {
            break;
        }
    }

    if (pos >= src.size() || src[pos] != '<') {
        if (dwFlags & SPF_PARSE_SSML_) return SPERR_UNSUPPORTED_FORMAT_;
        SPVTEXTFRAG_ f{};
        f.State = base;
        f.pTextStart = reinterpret_cast<const WCHAR *>(src.c_str());
        f.ulTextLen = (ULONG)src.size();
        f.ulTextSrcOffset = 0;
        out->frags.push_back(f);
        out->link();
        return S_OK;
    }

    struct StackItem { std::string tag; SPVSTATE_ st; };
    std::vector<StackItem> stack;
    bool saw_speak = false;

    while (pos < src.size()) {
        if (src[pos] == '<') {
            if (pos + 4 <= src.size() && src.compare(pos, 4, u"<!--") == 0) {
                size_t end = src.find(u"-->", pos + 4);
                if (end == std::u16string::npos) return SPERR_UNSUPPORTED_FORMAT_;
                pos = end + 3;
                continue;
            }
            size_t gt = pos + 1;
            char16_t in_q = 0;
            while (gt < src.size()) {
                if (in_q) { if (src[gt] == in_q) in_q = 0; }
                else if (src[gt] == '\'' || src[gt] == '"') in_q = src[gt];
                else if (src[gt] == '>') break;
                gt++;
            }
            if (gt >= src.size()) return SPERR_UNSUPPORTED_FORMAT_;

            size_t i = pos + 1;
            bool closing = false;
            if (i < gt && src[i] == '/') { closing = true; i++; }
            size_t tstart = i;
            while (i < gt && !is_ws(src[i]) && src[i] != '/') i++;
            std::string tag = sp_u16_to_ascii_lower(src.substr(tstart, i - tstart));
            bool self_close = (!closing && gt > pos + 1 && src[gt - 1] == '/');

            if (closing) {
                if (stack.empty() || stack.back().tag != tag) return SPERR_UNSUPPORTED_FORMAT_; /* unbalanced */
                stack.pop_back();
                pos = gt + 1;
                continue;
            }

            /* Parse attributes */
            std::vector<std::pair<std::string, std::u16string>> attrs;
            size_t aend = self_close ? gt - 1 : gt;
            while (i < aend) {
                while (i < aend && is_ws(src[i])) i++;
                if (i >= aend) break;
                size_t ns = i;
                while (i < aend && !is_ws(src[i]) && src[i] != '=') i++;
                std::string aname = sp_u16_to_ascii_lower(src.substr(ns, i - ns));
                while (i < aend && is_ws(src[i])) i++;
                std::u16string aval;
                if (i < aend && src[i] == '=') {
                    i++;
                    while (i < aend && is_ws(src[i])) i++;
                    if (i < aend && (src[i] == '\'' || src[i] == '"')) {
                        char16_t q = src[i++];
                        size_t vs = i;
                        while (i < aend && src[i] != q) i++;
                        aval = src.substr(vs, i - vs);
                        if (i < aend) i++;
                    }
                }
                if (!aname.empty()) attrs.emplace_back(std::move(aname), std::move(aval));
            }

            if (!saw_speak) {
                if (tag != "speak") return SPERR_UNSUPPORTED_FORMAT_;
                bool has_ver = false, has_lang = false;
                SPVSTATE_ root_st = base;
                for (const auto &kv : attrs) {
                    if (kv.first == "version") {
                        if (sp_u16_to_ascii_lower(sp_trim(kv.second)) != "1.0") return SPERR_UNSUPPORTED_FORMAT_;
                        has_ver = true;
                    } else if (kv.first == "xml:lang") {
                        if (!kv.second.empty()) {
                            root_st.LangID = sp_lang_from_ssml(kv.second);
                            has_lang = true;
                        }
                    }
                }
                if (!has_ver || !has_lang) return SPERR_UNSUPPORTED_FORMAT_;
                saw_speak = true;
                if (!self_close) stack.push_back({ tag, root_st });
                pos = gt + 1;
                continue;
            }

            SPVSTATE_ cur = stack.empty() ? base : stack.back().st;
            if (tag == "prosody" && !self_close) {
                for (const auto &kv : attrs) {
                    if (kv.first == "rate") sp_apply_prosody_rate(kv.second, &cur);
                    else if (kv.first == "volume") sp_apply_prosody_volume(kv.second, &cur);
                    else if (kv.first == "pitch") sp_apply_prosody_pitch(kv.second, &cur);
                }
            }
            if (!self_close) stack.push_back({ tag, cur });
            pos = gt + 1;
        } else {
            size_t tstart = pos;
            while (pos < src.size() && src[pos] != '<') pos++;
            if (saw_speak && pos > tstart) {
                SPVTEXTFRAG_ f{};
                f.State = stack.empty() ? base : stack.back().st;
                f.pTextStart = reinterpret_cast<const WCHAR *>(src.c_str() + tstart);
                f.ulTextLen = (ULONG)(pos - tstart);
                f.ulTextSrcOffset = (ULONG)tstart;
                out->frags.push_back(f);
            }
        }
    }
    if (!saw_speak || !stack.empty()) return SPERR_UNSUPPORTED_FORMAT_;
    out->link();
    return S_OK;
}

struct ISpeechVoiceStatus_ : IDispatch {
    virtual HRESULT WINAPI get_CurrentStreamNumber(LONG *n) = 0;
    virtual HRESULT WINAPI get_LastStreamNumberQueued(LONG *n) = 0;
    virtual HRESULT WINAPI get_LastHResult(LONG *hr) = 0;
    virtual HRESULT WINAPI get_RunningState(LONG *st) = 0;
    virtual HRESULT WINAPI get_InputWordPosition(LONG *p) = 0;
    virtual HRESULT WINAPI get_InputWordLength(LONG *l) = 0;
    virtual HRESULT WINAPI get_InputSentencePosition(LONG *p) = 0;
    virtual HRESULT WINAPI get_InputSentenceLength(LONG *l) = 0;
    virtual HRESULT WINAPI get_LastBookmark(BSTR *b) = 0;
    virtual HRESULT WINAPI get_LastBookmarkId(LONG *id) = 0;
    virtual HRESULT WINAPI get_PhonemeId(SHORT *id) = 0;
    virtual HRESULT WINAPI get_VisemeId(SHORT *id) = 0;
};

class SpVoiceStatusObj final : public tt::Com<SpVoiceStatusObj, ISpeechVoiceStatus_> {
    SPVOICESTATUS_ st_{};
public:
    explicit SpVoiceStatusObj(const SPVOICESTATUS_ &st) : st_(st) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<ISpeechVoiceStatus_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return default_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return default_get_type_info(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override { return default_get_ids_of_names(g, nm, n, ids); }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_CurrentStreamNumber(LONG *n) override { if (!n || !tt_mem_writable(n, 4)) return E_POINTER; *n = (LONG)st_.ulCurrentStream; return S_OK; }
    HRESULT WINAPI get_LastStreamNumberQueued(LONG *n) override { if (!n || !tt_mem_writable(n, 4)) return E_POINTER; *n = (LONG)st_.ulLastStreamQueued; return S_OK; }
    HRESULT WINAPI get_LastHResult(LONG *h) override { if (!h || !tt_mem_writable(h, 4)) return E_POINTER; *h = st_.hrLastResult; return S_OK; }
    HRESULT WINAPI get_RunningState(LONG *s) override { if (!s || !tt_mem_writable(s, 4)) return E_POINTER; *s = (LONG)st_.dwRunningState; return S_OK; }
    HRESULT WINAPI get_InputWordPosition(LONG *p) override { if (!p || !tt_mem_writable(p, 4)) return E_POINTER; *p = (LONG)st_.ulInputWordPos; return S_OK; }
    HRESULT WINAPI get_InputWordLength(LONG *l) override { if (!l || !tt_mem_writable(l, 4)) return E_POINTER; *l = (LONG)st_.ulInputWordLen; return S_OK; }
    HRESULT WINAPI get_InputSentencePosition(LONG *p) override { if (!p || !tt_mem_writable(p, 4)) return E_POINTER; *p = (LONG)st_.ulInputSentPos; return S_OK; }
    HRESULT WINAPI get_InputSentenceLength(LONG *l) override { if (!l || !tt_mem_writable(l, 4)) return E_POINTER; *l = (LONG)st_.ulInputSentLen; return S_OK; }
    HRESULT WINAPI get_LastBookmark(BSTR *b) override { return copy_bstr_out(u"", b); }
    HRESULT WINAPI get_LastBookmarkId(LONG *id) override { if (!id || !tt_mem_writable(id, 4)) return E_POINTER; *id = st_.lBookmarkId; return S_OK; }
    HRESULT WINAPI get_PhonemeId(SHORT *id) override { if (!id || !tt_mem_writable(id, 2)) return E_POINTER; *id = (SHORT)st_.PhonemeId; return S_OK; }
    HRESULT WINAPI get_VisemeId(SHORT *id) override { if (!id || !tt_mem_writable(id, 2)) return E_POINTER; *id = (SHORT)st_.VisemeId; return S_OK; }
};

class SpVoiceObj final : public ISpVoice_ {
    LONG refs_ = 1;
    std::atomic<uint32_t> life_refs_{ 1 };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    LONG rate_ = 0;
    USHORT volume_ = 100;
    DWORD priority_ = 0;
    DWORD alert_boundary_ = 0;
    ULONG sync_timeout_ = 10000;
    ULONG cur_stream_ = 0;
    ULONG last_queued_ = 0;
    DWORD running_state_ = 1; /* SPRS_DONE */
    HRESULT last_hr_ = S_OK;
    bool speaking_ = false;
    bool joining_ = false;
    bool spawning_ = false;
    bool dead_ = false;
    std::atomic<bool> joining_unwound_{ false };
    std::atomic<bool> speaking_unwound_{ false };
    HANDLE worker_ = nullptr;
    DWORD worker_tid_ = 0;
    DWORD speaking_tid_ = 0;
    std::shared_ptr<int> cur_cancel_;
    void *mta_cookie_ = nullptr;
    bool mta_inited_ = false;
    ULONGLONG interest_ = 0;
    ULONGLONG queued_interest_ = 0;
    VARIANT_BOOL allow_fmt_chg_ = VARIANT_TRUE;
    bool out_is_audio_ = true;
    ComBox<ISpObjectToken_> voice_tok_;
    ComBox<ISpObjectToken_> out_tok_;
    ComBox<ISpStreamFormat_> out_stream_;

    void add_life_ref() { life_refs_.fetch_add(1, std::memory_order_acq_rel); }
    void drop_life_ref()
    {
        if (life_refs_.fetch_sub(1, std::memory_order_acq_rel) == 1)
            delete this;
    }
    /* Host-only drop for at_end=true undos: never runs ~SpVoiceObj()/guest COM Release on terminator thread. */
    void drop_life_ref_if_not_last()
    {
        uint32_t cur = life_refs_.load(std::memory_order_acquire);
        while (cur > 1u) {
            if (life_refs_.compare_exchange_weak(cur, cur - 1u, std::memory_order_acq_rel, std::memory_order_acquire))
                return;
        }
    }
    static void undo_life_ref(void *p)
    {
        if (p) static_cast<SpVoiceObj *>(p)->drop_life_ref();
    }
    static void undo_joining_mark(void *p)
    {
        if (p) static_cast<SpVoiceObj *>(p)->joining_unwound_.store(true, std::memory_order_release);
    }
    static void undo_speaking_mark(void *p)
    {
        if (p) static_cast<SpVoiceObj *>(p)->speaking_unwound_.store(true, std::memory_order_release);
    }
    static DWORD cur_tid()
    {
        auto fn = lookup_fn<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
        return fn ? fn() : 0;
    }
    static void undo_joining(void *p)
    {
        if (!p) return;
        auto *self = static_cast<SpVoiceObj *>(p);
        tt::PlainLock l(self->mu_);
        self->joining_ = false;
        if (!self->joining_unwound_.load(std::memory_order_acquire))
            self->drop_life_ref_if_not_last();
        pthread_cond_broadcast(&self->cv_);
    }
    static void undo_speaking(void *p)
    {
        if (!p) return;
        auto *self = static_cast<SpVoiceObj *>(p);
        tt::PlainLock l(self->mu_);
        self->running_state_ = 1; /* SPRS_DONE */
        self->speaking_ = false;
        self->speaking_tid_ = 0;
        self->cur_cancel_.reset();
        if (!self->speaking_unwound_.load(std::memory_order_acquire))
            self->drop_life_ref_if_not_last();
        pthread_cond_broadcast(&self->cv_);
    }

    struct SpeakJob {
        SpVoiceObj *self = nullptr;
        std::u16string text;
        SpParsedFrags parsed;
        DWORD dwFlags = 0;
        LONG rate = 0;
        USHORT vol = 100;
        ULONG stream_num = 1;
        bool pace = true;
        ComBox<ISpObjectToken_> tok;
        ComBox<ISpTTSEngine_> eng;
        ComBox<ISpStreamFormat_> stm;
        std::shared_ptr<int> cancel;
    };

    void ensure_mta()
    {
        pthread_mutex_lock(&mu_);
        bool need = !mta_inited_;
        if (need) mta_inited_ = true;
        pthread_mutex_unlock(&mu_);
        if (!need) return;
        using fn_inc = HRESULT (WINAPI *)(void **);
        auto inc = lookup_fn<fn_inc>("ole32", "CoIncrementMTAUsage");
        if (inc) {
            void *cookie = nullptr;
            if (inc(&cookie) >= 0) {
                pthread_mutex_lock(&mu_);
                mta_cookie_ = cookie;
                pthread_mutex_unlock(&mu_);
            }
        }
    }

    /* Returns with mu_ held. Returns true if idle, false if caller is the active speaker/worker or ExitProcess is active. */
    bool lock_until_idle(bool abort_first)
    {
        tt::UnwindUndo join_ref_undo(nullptr, undo_life_ref);
        tt::UnwindUndo join_undo(nullptr, undo_joining, /*at_end=*/true);
        tt::UnwindUndo join_mark_undo(nullptr, undo_joining_mark);
        DWORD me = cur_tid();
        pthread_mutex_lock(&mu_);
        for (;;) {
            if (abort_first && cur_cancel_)
                __atomic_store_n(cur_cancel_.get(), 1, __ATOMIC_RELEASE);
            if (me && (me == speaking_tid_ || me == worker_tid_))
                return false;
            if (tt_process_only_exiter())
                return false;
            if (spawning_ || joining_) {
                pthread_cond_wait(&cv_, &mu_);
                continue;
            }
            if (worker_) {
                HANDLE h = worker_;
                DWORD wtid = worker_tid_;
                worker_ = nullptr;
                worker_tid_ = 0;
                joining_ = true;
                joining_unwound_.store(false, std::memory_order_relaxed);
                add_life_ref();
                join_ref_undo.held(this);
                join_undo.held(this);
                join_mark_undo.held(this);
                pthread_mutex_unlock(&mu_);
                using fn_wfso = DWORD (WINAPI *)(HANDLE, DWORD);
                using fn_ch = BOOL (WINAPI *)(HANDLE);
                auto wfso = lookup_fn<fn_wfso>("kernel32", "WaitForSingleObject");
                auto ch = lookup_fn<fn_ch>("kernel32", "CloseHandle");
                if (wfso && (!me || me != wtid) && !tt_process_only_exiter())
                    wfso(h, 0xFFFFFFFFu);
                if (ch) ch(h);
                pthread_mutex_lock(&mu_);
                joining_ = false;
                join_mark_undo.held(nullptr);
                join_undo.held(nullptr);
                join_ref_undo.held(nullptr);
                pthread_cond_broadcast(&cv_);
                pthread_mutex_unlock(&mu_);
                drop_life_ref();
                pthread_mutex_lock(&mu_);
                continue;
            }
            if (speaking_) {
                pthread_cond_wait(&cv_, &mu_);
                continue;
            }
            return true;
        }
    }

    static HRESULT execute_speak_job(SpeakJob *job)
    {
        static constexpr DWORD SPF_NLP_MASK_ = 1u << 6;
        HRESULT hr = S_OK;
        ComBox<ISpTTSEngine_> eng_box = job->eng;
        if ((!eng_box || !eng_box->ptr) && job->tok && job->tok->ptr) {
            ISpTTSEngine_ *raw = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = job->tok->ptr->CreateInstance(nullptr, 0x17u, IID_ISpTTSEngine_, (void **)&raw); }
            if (chr >= 0 && raw && tt_probe_com_iface(raw, 5, true))
                eng_box = adopt_com(raw);
            else if (raw && tt_probe_com_iface(raw, 3, true)) { tt::AppCall app; raw->Release(); }
        }
        if (eng_box && eng_box->ptr) {
            ISpTTSEngine_ *eng = eng_box->ptr;
            {
                WAVEFORMATEX_ wfx = default_pcm_wfx();
                GUID fmt = SPDFID_WaveFormatEx_;

                WAVEFORMATEX_ out_wfx = wfx;
                bool have_out_wfx = false;
                if (job->stm && job->stm->ptr) {
                    GUID ofmt{};
                    WAVEFORMATEX_ *ow = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = job->stm->ptr->GetFormat(&ofmt, &ow); }
                    if (ghr >= 0 && ow) {
                        if (tt_mem_readable(ow, sizeof(WAVEFORMATEX_))) {
                            out_wfx = *ow;
                            have_out_wfx = true;
                        }
                        tt_CoTaskMemFree(ow);
                    }
                }
                GUID eng_fmt = fmt;
                WAVEFORMATEX_ *ew = nullptr;
                const WAVEFORMATEX_ *target_wfx = have_out_wfx ? &out_wfx : &wfx;
                HRESULT ohr;
                { tt::AppCall app; ohr = eng->GetOutputFormat(&fmt, target_wfx, &eng_fmt, &ew); }
                if (ohr >= 0 && ew) {
                    if (tt_mem_readable(ew, sizeof(WAVEFORMATEX_))) {
                        wfx = *ew;
                        fmt = eng_fmt;
                    }
                    tt_CoTaskMemFree(ew);
                }
                bool resample = have_out_wfx &&
                                wfx.wFormatTag == 1 && out_wfx.wFormatTag == 1 &&
                                wfx.nChannels == 1 && out_wfx.nChannels == 1 &&
                                wfx.wBitsPerSample == 16 && out_wfx.wBitsPerSample == 16 &&
                                wfx.nSamplesPerSec != out_wfx.nSamplesPerSec &&
                                wfx.nSamplesPerSec > 0 && out_wfx.nSamplesPerSec > 0 &&
                                wfx.nSamplesPerSec <= 384000u && out_wfx.nSamplesPerSec <= 384000u &&
                                (uint64_t)out_wfx.nSamplesPerSec <= (uint64_t)wfx.nSamplesPerSec * 64ull &&
                                (uint64_t)wfx.nSamplesPerSec <= (uint64_t)out_wfx.nSamplesPerSec * 64ull;
                bool pace = job->pace;
                auto *site = new (std::nothrow) SpTTSEngineSiteObj(
                    job->rate, job->vol, job->stm, job->cancel,
                    wfx.nSamplesPerSec, out_wfx.nSamplesPerSec, wfx.nAvgBytesPerSec,
                    resample, pace);
                if (site) {
                    tt::UnwindUndo site_undo(site, [](void *p) { static_cast<SpTTSEngineSiteObj *>(p)->Release(); });
                    if (!job->parsed.frags.empty()) {
                        tt::AppCall app;
                        hr = eng->Speak(job->dwFlags & SPF_NLP_MASK_, fmt, &wfx, &job->parsed.frags[0],
                                        static_cast<ISpTTSEngineSite_ *>(site));
                    }
                    site_undo.end();
                    site->Release();
                } else {
                    hr = E_OUTOFMEMORY;
                }
            }
        }
        return hr;
    }

    static DWORD WINAPI async_worker_proc(void *arg)
    {
        auto *job = static_cast<SpeakJob *>(arg);
        SpVoiceObj *self = job->self;
        tt::UnwindUndo speak_ref_undo(self, undo_life_ref);
        tt::UnwindUndo speak_undo(self, undo_speaking, /*at_end=*/true);
        tt::UnwindUndo speak_mark_undo(self, undo_speaking_mark);
        {
            pthread_mutex_lock(&self->mu_);
            self->speaking_tid_ = cur_tid();
            while (self->spawning_ && !tt_process_only_exiter())
                pthread_cond_wait(&self->cv_, &self->mu_);
            pthread_mutex_unlock(&self->mu_);
        }
        tt::UnwindUndo job_undo(job, [](void *p) { delete static_cast<SpeakJob *>(p); });
        using fn_coinit = HRESULT (WINAPI *)(void *, DWORD);
        using fn_couninit = void (WINAPI *)(void);
        auto co_init = lookup_fn<fn_coinit>("ole32", "CoInitializeEx");
        auto co_uninit = lookup_fn<fn_couninit>("ole32", "CoUninitialize");
        bool did_co = (co_init && co_init(nullptr, 0 /* COINIT_MULTITHREADED */) >= 0);

        HRESULT hr = execute_speak_job(job);
        ULONG sn = job->stream_num;
        job_undo.held(nullptr);
        delete job; /* release ComBox refs off-lock */

        pthread_mutex_lock(&self->mu_);
        self->cur_stream_ = sn;
        self->last_hr_ = hr;
        self->running_state_ = 1; /* SPRS_DONE */
        self->speaking_ = false;
        self->speaking_tid_ = 0;
        self->cur_cancel_.reset();
        speak_mark_undo.end();
        speak_undo.end();
        speak_ref_undo.end();
        pthread_cond_broadcast(&self->cv_);
        pthread_mutex_unlock(&self->mu_);

        if (did_co && co_uninit) co_uninit();
        self->drop_life_ref();
        return 0;
    }

    class SpeechVoiceTearOff final : public ISpeechVoice_ {
        SpVoiceObj *p_;
    public:
        explicit SpeechVoiceTearOff(SpVoiceObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override
        {
            if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
            *n = 1;
            return S_OK;
        }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
        {
            if (!ti || !tt_mem_writable(ti, sizeof(ITypeInfo *))) return E_POINTER;
            *ti = nullptr;
            if (i != 0) return DISP_E_BADINDEX_;
            auto *o = new (std::nothrow) SpSimpleTypeInfoObj(IID_ISpeechVoice_);
            if (!o) return E_OUTOFMEMORY;
            *ti = static_cast<ITypeInfo *>(o);
            return S_OK;
        }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID, DISPID *ids) override
        {
            static const DispEntry kTbl[] = {
                { "Voice", 2 }, { "Rate", 5 }, { "Volume", 6 }, { "Speak", 12 },
                { "Pause", 14 }, { "Resume", 15 }, { "GetVoices", 17 }
            };
            return dispatch_get_ids(kTbl, 7, g, nm, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            if (res) tt_VariantInit(res);
            DISPPARAMS dpc{};
            bool has_dp = (dp && tt_mem_readable(dp, sizeof(DISPPARAMS)));
            if (has_dp) memcpy(&dpc, dp, sizeof(dpc));
            if (id == 5) {
                if (flags & 0x4u /* DISPATCH_PROPERTYPUT */) {
                    if (!has_dp || dpc.cArgs < 1 || !dpc.rgvarg ||
                        !tt_mem_readable(dpc.rgvarg, sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
                    VARIANT v;
                    HRESULT hr = safe_copy_variant_ind(&dpc.rgvarg[0], &v);
                    if (hr < 0) return hr;
                    LONG r = (v.vt == VT_I4) ? v.lVal : (v.vt == VT_I2 ? v.iVal : 0);
                    bool ok = (v.vt == VT_I4 || v.vt == VT_I2);
                    tt_VariantClear(&v);
                    if (!ok) return DISP_E_TYPEMISMATCH;
                    return put_Rate(r);
                }
                if (flags & 0x2u) {
                    LONG r = 0; HRESULT hr = get_Rate(&r);
                    if (hr >= 0 && res) { res->vt = VT_I4; res->lVal = r; }
                    return hr;
                }
            }
            if (id == 6) {
                if (flags & 0x4u) {
                    if (!has_dp || dpc.cArgs < 1 || !dpc.rgvarg ||
                        !tt_mem_readable(dpc.rgvarg, sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
                    VARIANT v;
                    HRESULT hr = safe_copy_variant_ind(&dpc.rgvarg[0], &v);
                    if (hr < 0) return hr;
                    LONG vol = (v.vt == VT_I4) ? v.lVal : (v.vt == VT_I2 ? v.iVal : -1);
                    bool ok = (v.vt == VT_I4 || v.vt == VT_I2);
                    tt_VariantClear(&v);
                    if (!ok) return DISP_E_TYPEMISMATCH;
                    return put_Volume(vol);
                }
                if (flags & 0x2u) {
                    LONG vol = 0; HRESULT hr = get_Volume(&vol);
                    if (hr >= 0 && res) { res->vt = VT_I4; res->lVal = vol; }
                    return hr;
                }
            }
            if (id == 2 && (flags & 0x2u)) { /* Voice (get) */
                IUnknown *v = nullptr;
                HRESULT hr = get_Voice(&v);
                if (hr < 0 || !v) return hr;
                IDispatch *d = nullptr;
                hr = v->QueryInterface(IID_IDispatch_, (void **)&d);
                v->Release();
                if (hr < 0) return hr;
                if (res) { res->vt = VT_DISPATCH; res->pdispVal = d; } else d->Release();
                return S_OK;
            }
            if (id == 2 && (flags & 0x8u)) { /* Voice (putref) */
                if (!has_dp || dpc.cArgs < 1 || !dpc.rgvarg ||
                    !tt_mem_readable(dpc.rgvarg, sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
                VARIANT v;
                HRESULT hr = safe_copy_variant_ind(&dpc.rgvarg[0], &v);
                if (hr < 0) return hr;
                if (v.vt != VT_DISPATCH && v.vt != VT_UNKNOWN) { tt_VariantClear(&v); return DISP_E_TYPEMISMATCH; }
                hr = putref_Voice(v.punkVal);
                tt_VariantClear(&v);
                return hr;
            }
            if (id == 12 && (flags & 0x1u)) { /* Speak(Text, [Flags]) -- rgvarg is reversed */
                if (!has_dp || dpc.cArgs < 1 || dpc.cArgs > 2 || !dpc.rgvarg ||
                    !tt_mem_readable(dpc.rgvarg, dpc.cArgs * sizeof(VARIANT))) return DISP_E_BADPARAMCOUNT_;
                VARIANT vt, vf;
                HRESULT hr = safe_copy_variant_ind(&dpc.rgvarg[dpc.cArgs - 1], &vt);
                if (hr < 0) return hr;
                DWORD fl = 0;
                if (dpc.cArgs == 2) {
                    hr = safe_copy_variant_ind(&dpc.rgvarg[0], &vf);
                    if (hr < 0) { tt_VariantClear(&vt); return hr; }
                    if (vf.vt == VT_I4 || vf.vt == VT_UI4) fl = (DWORD)vf.lVal;
                    else if (vf.vt == VT_I2) fl = (DWORD)(LONG)vf.iVal;
                    else hr = DISP_E_TYPEMISMATCH;
                    tt_VariantClear(&vf);
                }
                if (hr >= 0 && vt.vt != VT_BSTR) hr = DISP_E_TYPEMISMATCH;
                LONG num = 0;
                if (hr >= 0) hr = Speak(vt.bstrVal, fl, &num);
                tt_VariantClear(&vt);
                if (hr >= 0 && res) { res->vt = VT_I4; res->lVal = num; }
                return hr;
            }
            if (id == 14 && (flags & 0x1u)) return Pause();
            if (id == 15 && (flags & 0x1u)) return Resume();
            if (id == 17 && (flags & 0x1u)) {
                BSTR req = nullptr, opt = nullptr;
                VARIANT vreq, vopt;
                tt_VariantInit(&vreq); tt_VariantInit(&vopt);
                if (has_dp && dpc.cArgs > 0) {
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)dpc.cArgs, sizeof(VARIANT), &bytes) || !dpc.rgvarg ||
                        !tt_mem_readable(dpc.rgvarg, bytes)) return E_POINTER;
                    if (dpc.cArgs >= 2) {
                        if (safe_copy_variant_ind(&dpc.rgvarg[1], &vreq) >= 0 && vreq.vt == VT_BSTR) req = vreq.bstrVal;
                        if (safe_copy_variant_ind(&dpc.rgvarg[0], &vopt) >= 0 && vopt.vt == VT_BSTR) opt = vopt.bstrVal;
                    } else {
                        if (safe_copy_variant_ind(&dpc.rgvarg[0], &vreq) >= 0 && vreq.vt == VT_BSTR) req = vreq.bstrVal;
                    }
                }
                IUnknown *toks = nullptr;
                HRESULT hr = GetVoices(req, opt, &toks);
                tt_VariantClear(&vreq);
                tt_VariantClear(&vopt);
                if (hr >= 0 && toks) {
                    IDispatch *d = nullptr;
                    if (toks->QueryInterface(IID_IDispatch_, (void **)&d) >= 0 && d) {
                        if (res) { res->vt = VT_DISPATCH; res->pdispVal = d; }
                        else d->Release();
                    }
                    toks->Release();
                }
                return hr;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI get_Status(IUnknown **s) override
        {
            if (!s || !tt_mem_writable(s, sizeof(void *))) return E_POINTER;
            *s = nullptr;
            SPVOICESTATUS_ st{};
            HRESULT hr = p_->GetStatus(&st, nullptr);
            if (hr < 0) return hr;
            auto *o = new (std::nothrow) SpVoiceStatusObj(st);
            if (!o) return E_OUTOFMEMORY;
            *s = static_cast<IUnknown *>(o);
            return S_OK;
        }
        HRESULT WINAPI get_Voice(IUnknown **v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(void *))) return E_POINTER;
            ISpObjectToken_ *tok = nullptr;
            HRESULT hr = p_->GetVoice(&tok);
            if (hr < 0 || !tok) { *v = nullptr; return hr < 0 ? hr : S_FALSE; }
            ISpeechObjectToken_ *st = nullptr;
            { tt::AppCall app; hr = tok->QueryInterface(IID_ISpeechObjectToken_, (void **)&st); }
            { tt::AppCall app; tok->Release(); }
            if (hr < 0) return hr;
            *v = static_cast<IUnknown *>(st);
            return S_OK;
        }
        HRESULT WINAPI putref_Voice(IUnknown *v) override
        {
            if (!v) return p_->SetVoice(nullptr);
            if (!tt_probe_com_iface(v, 3, true)) return E_INVALIDARG;
            ISpObjectToken_ *tok = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = v->QueryInterface(IID_ISpObjectToken_, (void **)&tok); }
            if (hr < 0 || !tok || !tt_probe_com_iface(tok, 3, true)) return E_INVALIDARG;
            hr = p_->SetVoice(tok);
            { tt::AppCall app; tok->Release(); }
            return hr;
        }
        HRESULT WINAPI get_AudioOutput(IUnknown **o) override
        {
            if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
            *o = nullptr;
            ISpObjectToken_ *tok = nullptr;
            HRESULT hr = p_->GetOutputObjectToken(&tok);
            if (hr < 0 || !tok) return hr < 0 ? hr : S_OK;
            ISpeechObjectToken_ *st = nullptr;
            { tt::AppCall app; hr = tok->QueryInterface(IID_ISpeechObjectToken_, (void **)&st); }
            { tt::AppCall app; tok->Release(); }
            if (hr < 0) return hr;
            *o = static_cast<IUnknown *>(st);
            return S_OK;
        }
        HRESULT WINAPI putref_AudioOutput(IUnknown *o) override { return p_->SetOutput(o, TRUE); }
        HRESULT WINAPI get_AudioOutputStream(ISpeechBaseStream_ **o) override
        {
            if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
            *o = nullptr;
            ISpStreamFormat_ *s = nullptr;
            HRESULT hr = p_->GetOutputStream(&s);
            if (hr < 0 || !s) return hr < 0 ? hr : S_OK;
            ISpeechBaseStream_ *bs = nullptr;
            { tt::AppCall app; hr = s->QueryInterface(IID_ISpeechBaseStream_, (void **)&bs); }
            { tt::AppCall app; s->Release(); }
            if (hr < 0) return hr;
            *o = bs;
            return S_OK;
        }
        HRESULT WINAPI putref_AudioOutputStream(ISpeechBaseStream_ *o) override { return p_->SetOutput(o, TRUE); }
        HRESULT WINAPI get_Rate(LONG *r) override { return p_->GetRate(r); }
        HRESULT WINAPI put_Rate(LONG r) override { return p_->SetRate(r); }
        HRESULT WINAPI get_Volume(LONG *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER;
            USHORT us = 0; HRESULT hr = p_->GetVolume(&us); if (hr >= 0) *v = us; return hr;
        }
        HRESULT WINAPI put_Volume(LONG v) override
        {
            if (v < 0 || v > 100) return E_INVALIDARG;
            return p_->SetVolume((USHORT)v);
        }
        HRESULT WINAPI put_AllowAudioOutputFormatChangesOnNextSet(VARIANT_BOOL a) override
        {
            pthread_mutex_lock(&p_->mu_); p_->allow_fmt_chg_ = a ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_AllowAudioOutputFormatChangesOnNextSet(VARIANT_BOOL *a) override
        {
            if (!a || !tt_mem_writable(a, sizeof(VARIANT_BOOL))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_); VARIANT_BOOL v = p_->allow_fmt_chg_; pthread_mutex_unlock(&p_->mu_);
            *a = v;
            return S_OK;
        }
        HRESULT WINAPI get_EventInterests(DWORD *fl) override
        {
            if (!fl || !tt_mem_writable(fl, sizeof(DWORD))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_); DWORD v = (DWORD)p_->interest_; pthread_mutex_unlock(&p_->mu_);
            *fl = v;
            return S_OK;
        }
        HRESULT WINAPI put_EventInterests(DWORD fl) override { return p_->SetInterest(fl, fl); }
        HRESULT WINAPI put_Priority(DWORD pr) override { return p_->SetPriority(pr); }
        HRESULT WINAPI get_Priority(DWORD *pr) override { return p_->GetPriority(pr); }
        HRESULT WINAPI put_AlertBoundary(DWORD b) override { return p_->SetAlertBoundary(b); }
        HRESULT WINAPI get_AlertBoundary(DWORD *b) override { return p_->GetAlertBoundary(b); }
        HRESULT WINAPI put_SynchronousSpeakTimeout(LONG t) override { return p_->SetSyncSpeakTimeout((ULONG)t); }
        HRESULT WINAPI get_SynchronousSpeakTimeout(LONG *t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(LONG))) return E_POINTER;
            ULONG u = 0; HRESULT hr = p_->GetSyncSpeakTimeout(&u); if (hr >= 0) *t = (LONG)u; return hr;
        }
        HRESULT WINAPI Speak(BSTR text, DWORD flags, LONG *num) override
        {
            if (num && !tt_mem_writable(num, sizeof(LONG))) return E_POINTER;
            ULONG u = 0; HRESULT hr = p_->Speak(text, flags, &u); if (hr >= 0 && num) *num = (LONG)u; return hr;
        }
        HRESULT WINAPI SpeakStream(ISpeechBaseStream_ *, DWORD, LONG *num) override
        {
            if (num && !tt_mem_writable(num, sizeof(LONG))) return E_POINTER;
            if (num) *num = 0;
            return S_OK;
        }
        HRESULT WINAPI Pause() override { return p_->Pause(); }
        HRESULT WINAPI Resume() override { return p_->Resume(); }
        HRESULT WINAPI Skip(const BSTR type, LONG items, LONG *skipped) override
        {
            if (skipped && !tt_mem_writable(skipped, sizeof(LONG))) return E_POINTER;
            ULONG u = 0; HRESULT hr = p_->Skip(type, items, &u); if (hr >= 0 && skipped) *skipped = (LONG)u; return hr;
        }
        HRESULT WINAPI GetVoices(BSTR req, BSTR opt, IUnknown **t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
            *t = nullptr;
            auto *cat = new (std::nothrow) SpObjectTokenCategoryObj();
            if (!cat) return E_OUTOFMEMORY;
            std::u16string voices_cat = tt_utf8_to_u16("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices");
            HRESULT hr = cat->SetId(reinterpret_cast<const WCHAR *>(voices_cat.c_str()), FALSE);
            if (hr < 0) { cat->Release(); return hr; }
            IEnumSpObjectTokens_ *en = nullptr;
            hr = cat->EnumTokens(req, opt, &en);
            cat->Release();
            if (hr < 0 || !en) return hr;
            ISpeechObjectTokens_ *st = nullptr;
            hr = en->QueryInterface(IID_ISpeechObjectTokens_, (void **)&st);
            en->Release();
            if (hr < 0) return hr;
            *t = static_cast<IUnknown *>(st);
            return S_OK;
        }
        HRESULT WINAPI GetAudioOutputs(BSTR req, BSTR opt, IUnknown **t) override
        {
            if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
            *t = nullptr;
            auto *cat = new (std::nothrow) SpObjectTokenCategoryObj();
            if (!cat) return E_OUTOFMEMORY;
            std::u16string cat_id = tt_utf8_to_u16("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\AudioOutput");
            HRESULT hr = cat->SetId(reinterpret_cast<const WCHAR *>(cat_id.c_str()), FALSE);
            IEnumSpObjectTokens_ *en = nullptr;
            if (hr >= 0) hr = cat->EnumTokens(req, opt, &en);
            cat->Release();
            if (hr < 0 || !en) {
                auto *empty = new (std::nothrow) SpObjectTokenEnumObj();
                if (!empty) return E_OUTOFMEMORY;
                ISpeechObjectTokens_ *st = nullptr;
                hr = empty->QueryInterface(IID_ISpeechObjectTokens_, (void **)&st);
                empty->Release();
                if (hr < 0) return hr;
                *t = static_cast<IUnknown *>(st);
                return S_OK;
            }
            ISpeechObjectTokens_ *st = nullptr;
            hr = en->QueryInterface(IID_ISpeechObjectTokens_, (void **)&st);
            en->Release();
            if (hr < 0) return hr;
            *t = static_cast<IUnknown *>(st);
            return S_OK;
        }
        HRESULT WINAPI WaitUntilDone(LONG ms, VARIANT_BOOL *done) override
        {
            if (!done || !tt_mem_writable(done, sizeof(VARIANT_BOOL))) return E_POINTER;
            HRESULT hr = p_->WaitUntilDone((ULONG)ms);
            *done = (hr == S_OK) ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI SpeakCompleteEvent(LONG *h) override { if (!h || !tt_mem_writable(h, sizeof(LONG))) return E_POINTER; *h = 0; return S_OK; }
        HRESULT WINAPI IsUISupported(const BSTR, const VARIANT *, VARIANT_BOOL *s) override
        {
            if (!s || !tt_mem_writable(s, sizeof(VARIANT_BOOL))) return E_POINTER;
            *s = VARIANT_FALSE; return S_OK;
        }
        HRESULT WINAPI DisplayUI(LONG, BSTR, const BSTR, const VARIANT *) override { return SPERR_NOT_FOUND_; }
    };

    class ConnPtContainerTearOff final : public tt::IUnknown {
        SpVoiceObj *p_;
    public:
        explicit ConnPtContainerTearOff(SpVoiceObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum)
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            auto *en = new (std::nothrow) SingleEnumCPObj(nullptr, true);
            if (!en) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
            *ppEnum = static_cast<IEnumConnectionPoints_ *>(en);
            return S_OK;
        }
        virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, void **ppCP)
        {
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
            *ppCP = nullptr;
            if (!tt_mem_readable(tt_refiid_ptr(riid), sizeof(GUID))) return E_POINTER;
            return (HRESULT)0x80040200; /* CONNECT_E_NOCONNECTION */
        }
    };

    SpeechVoiceTearOff disp_{ this };
    ConnPtContainerTearOff cpc_{ this };
    void teardown()
    {
        ComBox<ISpObjectToken_> drop_v, drop_o;
        ComBox<ISpStreamFormat_> drop_s;
        pthread_mutex_lock(&mu_);
        dead_ = true;
        pthread_mutex_unlock(&mu_);
        lock_until_idle(true);
        drop_v = std::move(voice_tok_);
        drop_o = std::move(out_tok_);
        drop_s = std::move(out_stream_);
        pthread_mutex_unlock(&mu_);
        drop_v.reset();
        drop_o.reset();
        drop_s.reset();
    }
public:
    ~SpVoiceObj()
    {
        if (worker_) {
            auto ch = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            if (ch) ch(worker_);
            worker_ = nullptr;
        }
        voice_tok_.reset();
        out_tok_.reset();
        out_stream_.reset();
        if (mta_cookie_) {
            using fn_dec = HRESULT (WINAPI *)(void *);
            auto dec = lookup_fn<fn_dec>("ole32", "CoDecrementMTAUsage");
            if (dec) dec(mta_cookie_);
            mta_cookie_ = nullptr;
        }
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            teardown();
            drop_life_ref();
        }
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ICPC = { 0xb196b284, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpNotifySource_ || *riid == IID_ISpEventSource_ || *riid == IID_ISpVoice_) {
            AddRef(); *out = static_cast<ISpVoice_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_ || *riid == IID_ISpeechVoice_) {
            AddRef(); *out = static_cast<ISpeechVoice_ *>(&disp_); return S_OK;
        }
        if (*riid == kIID_ICPC) {
            AddRef(); *out = static_cast<ConnPtContainerTearOff *>(&cpc_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpVoice_ *>(this), *riid, out);
    }
    HRESULT WINAPI SetNotifySink(IUnknown *) override { return S_OK; }
    HRESULT WINAPI SetNotifyWindowMessage(HANDLE, UINT, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyCallbackFunction(void *, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyCallbackInterface(IUnknown *, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyWin32Event() override { return S_OK; }
    HRESULT WINAPI WaitForNotifyEvent(DWORD) override { return S_OK; }
    HANDLE  WINAPI GetNotifyEventHandle() override { return nullptr; }
    HRESULT WINAPI SetInterest(ULONGLONG ev, ULONGLONG q) override
    {
        pthread_mutex_lock(&mu_); interest_ = ev; queued_interest_ = q; pthread_mutex_unlock(&mu_); return S_OK;
    }
    HRESULT WINAPI GetEvents(ULONG, void *, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    HRESULT WINAPI GetInfo(SPEVENTSOURCEINFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(SPEVENTSOURCEINFO_))) return E_POINTER;
        ULONGLONG ev = 0, q = 0;
        pthread_mutex_lock(&mu_);
        ev = interest_; q = queued_interest_;
        pthread_mutex_unlock(&mu_);
        info->ullEventInterest = ev; info->ullQueuedInterest = q; info->ulCount = 0;
        return S_OK;
    }
    HRESULT WINAPI SetOutput(IUnknown *unk, BOOL allow_fmt_changes) override
    {
        ensure_mta();
        if (unk && !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        ComBox<ISpObjectToken_> ntok, otok;
        ComBox<ISpStreamFormat_> nstm, ostm;
        HRESULT ok_hr = S_OK;
        bool is_audio = true;
        if (unk) {
            ISpObjectToken_ *t = nullptr;
            ISpAudio_ *aud = nullptr;
            ISpStreamFormat_ *s = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = unk->QueryInterface(IID_ISpAudio_, (void **)&aud); }
            if (qhr >= 0 && aud) {
                if (!tt_probe_com_slots(aud, {4, 14})) { tt::com_release_safe(aud); return E_INVALIDARG; }
                nstm = adopt_com(static_cast<ISpStreamFormat_ *>(aud));
                if (!nstm) return E_OUTOFMEMORY;
                if (allow_fmt_changes) ok_hr = S_FALSE;
            } else {
                { tt::AppCall app; qhr = unk->QueryInterface(IID_ISpObjectToken_, (void **)&t); }
                if (qhr >= 0 && t) {
                    if (!tt_probe_com_slots(t, {})) { tt::com_release_safe(t); return E_INVALIDARG; }
                    ntok = adopt_com(t);
                    if (!ntok) return E_OUTOFMEMORY;
                } else {
                    { tt::AppCall app; qhr = unk->QueryInterface(IID_ISpStreamFormat_, (void **)&s); }
                    if (qhr >= 0 && s) {
                        if (!tt_probe_com_slots(s, {4, 14})) { tt::com_release_safe(s); return E_INVALIDARG; }
                        nstm = adopt_com(s);
                        if (!nstm) return E_OUTOFMEMORY;
                        is_audio = false;
                    } else {
                        return E_INVALIDARG;
                    }
                }
            }
        }
        pthread_mutex_lock(&mu_);
        otok = std::move(out_tok_); ostm = std::move(out_stream_);
        out_tok_ = std::move(ntok); out_stream_ = std::move(nstm);
        out_is_audio_ = is_audio;
        allow_fmt_chg_ = allow_fmt_changes ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        return ok_hr;
    }
    HRESULT WINAPI GetOutputObjectToken(ISpObjectToken_ **tok) override
    {
        if (!tok || !tt_mem_writable(tok, sizeof(ISpObjectToken_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpObjectToken_> b = out_tok_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *tok = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetOutputStream(ISpStreamFormat_ **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(ISpStreamFormat_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpStreamFormat_> b = out_stream_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *s = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Pause() override { return S_OK; }
    HRESULT WINAPI Resume() override { return S_OK; }
    HRESULT WINAPI SetVoice(ISpObjectToken_ *tok) override
    {
        ensure_mta();
        if (tok && !tt_probe_com_slots(tok, {18})) return E_INVALIDARG;
        if (tok) { tt::AppCall app; tok->AddRef(); }
        ComBox<ISpObjectToken_> nb = adopt_com(tok), old;
        if (tok && !nb) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); old = std::move(voice_tok_); voice_tok_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetVoice(ISpObjectToken_ **tok) override
    {
        if (!tok || !tt_mem_writable(tok, sizeof(ISpObjectToken_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpObjectToken_> b = voice_tok_; pthread_mutex_unlock(&mu_);
        if (!b || !b->ptr) {
            std::u16string voices_cat = tt_utf8_to_u16("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices");
            std::u16string def_id = sp_default_voice_id();
            auto *cat = new (std::nothrow) SpObjectTokenCategoryObj();
            if (cat) {
                if (cat->SetId(reinterpret_cast<const WCHAR *>(voices_cat.c_str()), FALSE) >= 0) {
                    WCHAR *w = nullptr;
                    if (cat->GetDefaultTokenId(&w) >= 0 && w) {
                        std::u16string d;
                        if (safe_read_wstr(w, &d, false) && !d.empty()) def_id = std::move(d);
                        tt_CoTaskMemFree(w);
                    }
                }
                cat->Release();
            }
            ISpObjectToken_ *nt = sp_create_token_iface(voices_cat, def_id, false);
            if (!nt) nt = sp_create_token_iface(voices_cat, sp_default_voice_id(), true);
            if (!nt) { *tok = nullptr; return E_OUTOFMEMORY; }
            ComBox<ISpObjectToken_> nb = adopt_com(nt);
            if (!nb) { *tok = nullptr; return E_OUTOFMEMORY; }
            pthread_mutex_lock(&mu_);
            if (!voice_tok_ || !voice_tok_->ptr) voice_tok_ = nb;
            b = voice_tok_;
            pthread_mutex_unlock(&mu_);
        }
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *tok = b_pin.ptr();
        return b_pin ? S_OK : SPERR_NOT_FOUND_;
    }
    HRESULT WINAPI Speak(const WCHAR *pwcs, DWORD dwFlags, ULONG *num) override
    {
        std::u16string s;
        if (!safe_read_wstr(pwcs, &s, true)) return E_INVALIDARG;
        if (num && !tt_mem_writable(num, sizeof(ULONG))) return E_POINTER;
        static constexpr DWORD SPF_ASYNC_            = 1u << 0;
        static constexpr DWORD SPF_PURGEBEFORESPEAK_ = 1u << 1;
        ensure_mta();
        if (!pwcs) {
            if (dwFlags & SPF_PURGEBEFORESPEAK_) {
                lock_until_idle(true);
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
            return E_INVALIDARG;
        }
        auto *job = new (std::nothrow) SpeakJob();
        if (!job) return E_OUTOFMEMORY;
        job->self = this;
        job->text = std::move(s);
        job->dwFlags = dwFlags;
        HRESULT hr = sp_parse_ssml_or_text(job->text, dwFlags, &job->parsed);
        if (hr < 0) { delete job; return hr; }

        ISpObjectToken_ *tok = nullptr;
        GetVoice(&tok);
        job->tok = adopt_com(tok);
        if (job->tok && job->tok->ptr) {
            ISpTTSEngine_ *eng = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = job->tok->ptr->CreateInstance(nullptr, 0x17u, IID_ISpTTSEngine_, (void **)&eng); }
            if (chr >= 0 && eng) {
                if (tt_probe_com_iface(eng, 5, true)) job->eng = adopt_com(eng);
                else if (tt_probe_com_iface(eng, 3, true)) { tt::AppCall app; eng->Release(); }
            }
        }
        job->cancel = std::make_shared<int>(0);

        tt::UnwindUndo speak_ref_undo(nullptr, undo_life_ref);
        tt::UnwindUndo speak_undo(nullptr, undo_speaking, /*at_end=*/true);
        tt::UnwindUndo speak_mark_undo(nullptr, undo_speaking_mark);
        tt::UnwindUndo job_undo(nullptr, [](void *p) { delete static_cast<SpeakJob *>(p); });

        if (!lock_until_idle((dwFlags & SPF_PURGEBEFORESPEAK_) != 0) || dead_) {
            pthread_mutex_unlock(&mu_);
            delete job;
            return (HRESULT)0x80045064u /* SPERR_REENTER_SYNCHRONIZE */;
        }
        job->rate = rate_;
        job->vol = volume_;
        job->stm = out_stream_;
        job->pace = out_is_audio_;
        ULONG n = (last_queued_ = 1);
        job->stream_num = n;
        speaking_ = true;
        speaking_unwound_.store(false, std::memory_order_relaxed);
        running_state_ = 2; /* SPRS_IS_SPEAKING */
        cur_cancel_ = job->cancel;
        if (dwFlags & SPF_ASYNC_) {
            speaking_tid_ = 0;
            spawning_ = true;
            add_life_ref(); /* worker's ref */
            add_life_ref(); /* spawner's ref until worker_ is published */
            pthread_mutex_unlock(&mu_);

            DWORD err = 0;
            HANDLE h = tt_thread_create_native((void *)async_worker_proc, job, &err);
            if (!h) {
                pthread_mutex_lock(&mu_);
                spawning_ = false;
                speaking_ = false;
                running_state_ = 1;
                cur_cancel_.reset();
                pthread_cond_broadcast(&cv_);
                pthread_mutex_unlock(&mu_);
                delete job;
                drop_life_ref();
                drop_life_ref();
                return E_OUTOFMEMORY;
            }
            auto gtid = lookup_fn<DWORD (WINAPI *)(HANDLE)>("kernel32", "GetThreadId");
            DWORD wtid = gtid ? gtid(h) : 0;
            HANDLE stale_h = nullptr;
            pthread_mutex_lock(&mu_);
            if (dead_) {
                stale_h = h;
                if (cur_cancel_) __atomic_store_n(cur_cancel_.get(), 1, __ATOMIC_RELEASE);
            } else {
                worker_ = h;
                worker_tid_ = wtid;
            }
            spawning_ = false;
            pthread_cond_broadcast(&cv_);
            pthread_mutex_unlock(&mu_);
            if (stale_h) {
                auto wfso = lookup_fn<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
                auto ch = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
                if (wfso && !tt_process_only_exiter()) wfso(stale_h, 0xFFFFFFFFu);
                if (ch) ch(stale_h);
            }
            drop_life_ref();
            if (num) *num = n;
            return S_OK;
        }
        speaking_tid_ = cur_tid();
        add_life_ref();
        speak_ref_undo.held(this);
        speak_undo.held(this);
        speak_mark_undo.held(this);
        job_undo.held(job);
        pthread_mutex_unlock(&mu_);

        hr = execute_speak_job(job);
        job_undo.held(nullptr);
        delete job;

        pthread_mutex_lock(&mu_);
        cur_stream_ = n;
        last_hr_ = hr;
        running_state_ = 1; /* SPRS_DONE */
        speaking_ = false;
        speaking_tid_ = 0;
        cur_cancel_.reset();
        speak_mark_undo.end();
        speak_undo.end();
        speak_ref_undo.end();
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        drop_life_ref();

        if (hr < 0) return hr;
        if (num) *num = n;
        return S_OK;
    }
    HRESULT WINAPI SpeakStream(IStream_ *s, DWORD, ULONG *num) override
    {
        if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
        if (num && !tt_mem_writable(num, sizeof(ULONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); ULONG n = ++last_queued_; cur_stream_ = n; pthread_mutex_unlock(&mu_);
        if (num) *num = n;
        return S_OK;
    }
    HRESULT WINAPI GetStatus(SPVOICESTATUS_ *st, WCHAR **bm) override
    {
        if (st && !tt_mem_writable(st, sizeof(SPVOICESTATUS_))) return E_POINTER;
        if (bm && !tt_mem_writable(bm, sizeof(WCHAR *))) return E_POINTER;
        if (bm) *bm = nullptr;
        if (st) {
            ULONG cur = 0, lastq = 0; DWORD rstate = 0; HRESULT lhr = S_OK;
            pthread_mutex_lock(&mu_);
            cur = cur_stream_;
            lastq = last_queued_;
            rstate = running_state_;
            lhr = last_hr_;
            pthread_mutex_unlock(&mu_);
            memset(st, 0, sizeof(*st));
            st->ulCurrentStream = cur;
            st->ulLastStreamQueued = lastq;
            st->dwRunningState = rstate;
            st->hrLastResult = lhr;
        }
        return S_OK;
    }
    HRESULT WINAPI Skip(const WCHAR *t, LONG, ULONG *sk) override
    {
        std::u16string s; if (!safe_read_wstr(t, &s, true)) return E_INVALIDARG;
        if (sk && !tt_mem_writable(sk, sizeof(ULONG))) return E_POINTER;
        if (sk) *sk = 0;
        return S_OK;
    }
    HRESULT WINAPI SetPriority(DWORD p) override { pthread_mutex_lock(&mu_); priority_ = p; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetPriority(DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; pthread_mutex_lock(&mu_); DWORD v = priority_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI SetAlertBoundary(DWORD b) override { pthread_mutex_lock(&mu_); alert_boundary_ = b; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetAlertBoundary(DWORD *b) override { if (!b || !tt_mem_writable(b, sizeof(DWORD))) return E_POINTER; pthread_mutex_lock(&mu_); DWORD v = alert_boundary_; pthread_mutex_unlock(&mu_); *b = v; return S_OK; }
    HRESULT WINAPI SetRate(LONG r) override { pthread_mutex_lock(&mu_); rate_ = r; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetRate(LONG *r) override { if (!r || !tt_mem_writable(r, sizeof(LONG))) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = rate_; pthread_mutex_unlock(&mu_); *r = v; return S_OK; }
    HRESULT WINAPI SetVolume(USHORT v) override { if (v > 100) return E_INVALIDARG; pthread_mutex_lock(&mu_); volume_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetVolume(USHORT *v) override { if (!v || !tt_mem_writable(v, sizeof(USHORT))) return E_POINTER; pthread_mutex_lock(&mu_); USHORT val = volume_; pthread_mutex_unlock(&mu_); *v = val; return S_OK; }
    HRESULT WINAPI WaitUntilDone(ULONG msTimeout) override
    {
        DWORD me = cur_tid();
        pthread_mutex_lock(&mu_);
        if (me && (me == speaking_tid_ || me == worker_tid_)) {
            pthread_mutex_unlock(&mu_);
            return S_FALSE;
        }
        if (msTimeout == 0xFFFFFFFFu) {
            while (speaking_ && !tt_process_only_exiter()) pthread_cond_wait(&cv_, &mu_);
        } else if (speaking_) {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t add_ns = (uint64_t)msTimeout * 1000000ull;
            uint64_t tot_ns = (uint64_t)ts.tv_nsec + add_ns;
            ts.tv_sec += (time_t)(tot_ns / 1000000000ull);
            ts.tv_nsec = (long)(tot_ns % 1000000000ull);
            while (speaking_ && !tt_process_only_exiter()) {
                int rc = pthread_cond_clockwait(&cv_, &mu_, CLOCK_MONOTONIC, &ts);
                if (rc != 0 && rc != EINTR) break;
            }
        }
        bool still = speaking_;
        pthread_mutex_unlock(&mu_);
        return still ? S_FALSE : S_OK;
    }
    HRESULT WINAPI SetSyncSpeakTimeout(ULONG t) override { pthread_mutex_lock(&mu_); sync_timeout_ = t; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetSyncSpeakTimeout(ULONG *t) override { if (!t || !tt_mem_writable(t, sizeof(ULONG))) return E_POINTER; pthread_mutex_lock(&mu_); ULONG v = sync_timeout_; pthread_mutex_unlock(&mu_); *t = v; return S_OK; }
    HANDLE  WINAPI SpeakCompleteEvent() override { return nullptr; }
    HRESULT WINAPI IsUISupported(const WCHAR *, void *, ULONG, BOOL *s) override { if (!s || !tt_mem_writable(s, sizeof(BOOL))) return E_POINTER; *s = FALSE; return S_OK; }
    HRESULT WINAPI DisplayUI(HANDLE, const WCHAR *, const WCHAR *, void *, ULONG) override { return SPERR_NOT_FOUND_; }
};

struct SPRECOCONTEXTSTATUS_ {
    DWORD eInterference;
    WCHAR szRequestTypeOfUI[255];
    DWORD dwReserved1;
    DWORD dwReserved2;
};
static_assert(sizeof(SPRECOCONTEXTSTATUS_) == 524, "SPRECOCONTEXTSTATUS ABI size");

struct ISpRecoContext_ : ISpEventSource_ {
    virtual HRESULT WINAPI GetRecognizer(ISpRecognizer_ **recognizer) = 0;
    virtual HRESULT WINAPI CreateGrammar(ULONGLONG grammar_id, IUnknown **grammar) = 0;
    virtual HRESULT WINAPI GetStatus(SPRECOCONTEXTSTATUS_ *status) = 0;
    virtual HRESULT WINAPI GetMaxAlternates(ULONG *alternates) = 0;
    virtual HRESULT WINAPI SetMaxAlternates(ULONG alternates) = 0;
    virtual HRESULT WINAPI SetAudioOptions(DWORD options, const GUID *format, const WAVEFORMATEX_ *wave) = 0;
    virtual HRESULT WINAPI GetAudioOptions(DWORD *options, GUID *format, WAVEFORMATEX_ **wave) = 0;
    virtual HRESULT WINAPI DeserializeResult(const void *serialized, IUnknown **result) = 0;
    virtual HRESULT WINAPI Bookmark(DWORD options, ULONGLONG position, LPARAM event) = 0;
    virtual HRESULT WINAPI SetAdaptationData(const WCHAR *data, ULONG count) = 0;
    virtual HRESULT WINAPI Pause(DWORD reserved) = 0;
    virtual HRESULT WINAPI Resume(DWORD reserved) = 0;
    virtual HRESULT WINAPI SetVoice(ISpVoice_ *voice, BOOL changes) = 0;
    virtual HRESULT WINAPI GetVoice(ISpVoice_ **voice) = 0;
    virtual HRESULT WINAPI SetVoicePurgeEvent(ULONGLONG interest) = 0;
    virtual HRESULT WINAPI GetVoicePurgeEvent(ULONGLONG *interest) = 0;
    virtual HRESULT WINAPI SetContextState(DWORD state) = 0;
    virtual HRESULT WINAPI GetContextState(DWORD *state) = 0;
};

class SpRecoContextObj final : public tt::Com<SpRecoContextObj, ISpRecoContext_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<ISpRecognizer_> reco_;
    ComBox<ISpVoice_> voice_;
    HANDLE notify_ev_ = nullptr;
    ULONGLONG interest_ = 0;
    ULONGLONG queued_interest_ = 0;
    ULONG max_alternates_ = 1;
    DWORD audio_opts_ = 0;
    GUID audio_fmt_{};
    ULONGLONG voice_purge_ = 0;
    DWORD ctx_state_ = 1; /* SPCS_ENABLED */
    ULONG pause_cnt_ = 0;
public:
    explicit SpRecoContextObj(ISpRecognizer_ *r)
    {
        if (r) { { tt::AppCall app; r->AddRef(); } reco_ = adopt_com(r); }
    }
    ~SpRecoContextObj()
    {
        if (notify_ev_) {
            using fn_ch = BOOL (WINAPI *)(HANDLE);
            if (auto fn = lookup_fn<fn_ch>("kernel32", "CloseHandle")) fn(notify_ev_);
        }
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpNotifySource_ ||
            *riid == IID_ISpEventSource_ || *riid == IID_ISpRecoContext_) {
            AddRef(); *out = static_cast<ISpRecoContext_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    /* ISpNotifySource */
    HRESULT WINAPI SetNotifySink(IUnknown *) override { return S_OK; }
    HRESULT WINAPI SetNotifyWindowMessage(HANDLE, UINT, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyCallbackFunction(void *, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyCallbackInterface(IUnknown *, WPARAM, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetNotifyWin32Event() override
    {
        pthread_mutex_lock(&mu_);
        if (!notify_ev_) {
            using fn_ce = HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *);
            if (auto fn = lookup_fn<fn_ce>("kernel32", "CreateEventW"))
                notify_ev_ = fn(nullptr, TRUE, FALSE, nullptr);
        }
        HANDLE ev = notify_ev_;
        pthread_mutex_unlock(&mu_);
        return ev ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI WaitForNotifyEvent(DWORD ms) override
    {
        pthread_mutex_lock(&mu_);
        HANDLE ev = notify_ev_;
        pthread_mutex_unlock(&mu_);
        if (!ev) return S_FALSE;
        using fn_w = DWORD (WINAPI *)(HANDLE, DWORD);
        auto fn = lookup_fn<fn_w>("kernel32", "WaitForSingleObject");
        if (!fn) return S_FALSE;
        DWORD r = fn(ev, ms);
        return r == 0 ? S_OK : S_FALSE;
    }
    HANDLE WINAPI GetNotifyEventHandle() override
    {
        pthread_mutex_lock(&mu_);
        HANDLE ev = notify_ev_;
        pthread_mutex_unlock(&mu_);
        return ev;
    }
    /* ISpEventSource */
    HRESULT WINAPI SetInterest(ULONGLONG ev, ULONGLONG q) override
    {
        pthread_mutex_lock(&mu_); interest_ = ev; queued_interest_ = q; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetEvents(ULONG count, void *array, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
        if (fetched) *fetched = 0;
        if (count > 0 && (!array || !tt_probe_write_array(array, count, TT_64 ? 32u : 24u))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetInfo(SPEVENTSOURCEINFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(SPEVENTSOURCEINFO_))) return E_POINTER;
        ULONGLONG ev = 0, q = 0;
        pthread_mutex_lock(&mu_); ev = interest_; q = queued_interest_; pthread_mutex_unlock(&mu_);
        info->ullEventInterest = ev;
        info->ullQueuedInterest = q;
        info->ulCount = 0;
        return S_OK;
    }
    /* ISpRecoContext */
    HRESULT WINAPI GetRecognizer(ISpRecognizer_ **recognizer) override
    {
        if (!recognizer || !tt_mem_writable(recognizer, sizeof(void *))) return E_POINTER;
        *recognizer = nullptr;
        ComBox<ISpRecognizer_> r;
        pthread_mutex_lock(&mu_); r = reco_; pthread_mutex_unlock(&mu_);
        if (!r || !r->ptr) return E_FAIL;
        { tt::AppCall app; r->ptr->AddRef(); }
        *recognizer = r->ptr;
        return S_OK;
    }
    HRESULT WINAPI CreateGrammar(ULONGLONG, IUnknown **grammar) override
    {
        if (!grammar || !tt_mem_writable(grammar, sizeof(void *))) return E_POINTER;
        *grammar = nullptr;
        return SPERR_NOT_FOUND_;
    }
    HRESULT WINAPI GetStatus(SPRECOCONTEXTSTATUS_ *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(SPRECOCONTEXTSTATUS_))) return E_POINTER;
        memset(status, 0, sizeof(*status));
        return S_OK;
    }
    HRESULT WINAPI GetMaxAlternates(ULONG *alternates) override
    {
        if (!alternates || !tt_mem_writable(alternates, sizeof(ULONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); ULONG v = max_alternates_; pthread_mutex_unlock(&mu_);
        *alternates = v;
        return S_OK;
    }
    HRESULT WINAPI SetMaxAlternates(ULONG alternates) override
    {
        pthread_mutex_lock(&mu_); max_alternates_ = alternates; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetAudioOptions(DWORD options, const GUID *format, const WAVEFORMATEX_ *wave) override
    {
        if (options > 1u) return E_INVALIDARG;
        GUID g{};
        if (format) {
            if (!tt_mem_readable(format, sizeof(GUID))) return E_POINTER;
            memcpy(&g, format, sizeof(GUID));
        }
        if (wave && !tt_mem_readable(wave, sizeof(WAVEFORMATEX_))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        audio_opts_ = options;
        if (format) audio_fmt_ = g;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetAudioOptions(DWORD *options, GUID *format, WAVEFORMATEX_ **wave) override
    {
        if (options && !tt_mem_writable(options, sizeof(DWORD))) return E_POINTER;
        if (format && !tt_mem_writable(format, sizeof(GUID))) return E_POINTER;
        if (wave && !tt_mem_writable(wave, sizeof(WAVEFORMATEX_ *))) return E_POINTER;
        if (wave) *wave = nullptr;
        DWORD o = 0; GUID g{};
        pthread_mutex_lock(&mu_); o = audio_opts_; g = audio_fmt_; pthread_mutex_unlock(&mu_);
        if (options) *options = o;
        if (format) memcpy(format, &g, sizeof(GUID));
        return S_OK;
    }
    HRESULT WINAPI DeserializeResult(const void *serialized, IUnknown **result) override
    {
        if (!result || !tt_mem_writable(result, sizeof(void *))) return E_POINTER;
        *result = nullptr;
        if (!serialized || !tt_mem_readable(serialized, sizeof(ULONG))) return E_INVALIDARG;
        return E_INVALIDARG;
    }
    HRESULT WINAPI Bookmark(DWORD, ULONGLONG, LPARAM) override { return S_OK; }
    HRESULT WINAPI SetAdaptationData(const WCHAR *data, ULONG count) override
    {
        if (count > 0 && (!data || !tt_probe_read_array(data, count, sizeof(WCHAR)))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Pause(DWORD reserved) override
    {
        if (reserved != 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); pause_cnt_++; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Resume(DWORD reserved) override
    {
        if (reserved != 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); if (pause_cnt_ > 0) pause_cnt_--; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetVoice(ISpVoice_ *voice, BOOL) override
    {
        if (voice && !tt_probe_com_iface(voice, 3, true)) return E_POINTER;
        ComBox<ISpVoice_> nv, ov;
        if (voice) { { tt::AppCall app; voice->AddRef(); } nv = adopt_com(voice); }
        pthread_mutex_lock(&mu_); ov = std::move(voice_); voice_ = std::move(nv); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetVoice(ISpVoice_ **voice) override
    {
        if (!voice || !tt_mem_writable(voice, sizeof(void *))) return E_POINTER;
        *voice = nullptr;
        ComBox<ISpVoice_> v;
        pthread_mutex_lock(&mu_); v = voice_; pthread_mutex_unlock(&mu_);
        if (v && v->ptr) { { tt::AppCall app; v->ptr->AddRef(); } *voice = v->ptr; return S_OK; }
        auto *nv = new (std::nothrow) SpVoiceObj();
        if (!nv) return E_OUTOFMEMORY;
        ComBox<ISpVoice_> box = adopt_com(static_cast<ISpVoice_ *>(nv));
        pthread_mutex_lock(&mu_);
        if (!voice_ || !voice_->ptr) voice_ = box;
        v = voice_;
        pthread_mutex_unlock(&mu_);
        { tt::AppCall app; v->ptr->AddRef(); }
        *voice = v->ptr;
        return S_OK;
    }
    HRESULT WINAPI SetVoicePurgeEvent(ULONGLONG interest) override
    {
        pthread_mutex_lock(&mu_); voice_purge_ = interest; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetVoicePurgeEvent(ULONGLONG *interest) override
    {
        if (!interest || !tt_mem_writable(interest, sizeof(ULONGLONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); ULONGLONG v = voice_purge_; pthread_mutex_unlock(&mu_);
        *interest = v;
        return S_OK;
    }
    HRESULT WINAPI SetContextState(DWORD state) override
    {
        if (state > 1u) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); ctx_state_ = state; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetContextState(DWORD *state) override
    {
        if (!state || !tt_mem_writable(state, sizeof(DWORD))) return E_POINTER;
        pthread_mutex_lock(&mu_); DWORD v = ctx_state_; pthread_mutex_unlock(&mu_);
        *state = v;
        return S_OK;
    }
};

class SpSharedRecognizerObj final : public tt::Com<SpSharedRecognizerObj, ISpRecognizer_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD reco_state_ = 1; /* SPRST_ACTIVE */
    ComBox<ISpObjectToken_> reco_tok_;
    ComBox<ISpObjectToken_> profile_tok_;
    ComBox<ISpObjectToken_> in_tok_;
    ComBox<ISpStreamFormat_> in_stream_;
    std::vector<std::pair<std::u16string, LONG>> num_props_;
    std::vector<std::pair<std::u16string, std::u16string>> str_props_;
    P4NullDispatchTearOff<SpSharedRecognizerObj> disp_{ this };
public:
    ~SpSharedRecognizerObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpProperties_ || *riid == IID_ISpRecognizer_) {
            AddRef(); *out = static_cast<ISpRecognizer_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_) {
            AddRef(); *out = static_cast<IDispatch *>(&disp_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<ISpRecognizer_ *>(this), *riid, out);
    }
    HRESULT WINAPI SetPropertyNum(const WCHAR *nm, LONG v) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        for (auto &p : num_props_) { if (ascii_ieq(p.first, k)) { p.second = v; pthread_mutex_unlock(&mu_); return S_OK; } }
        num_props_.emplace_back(std::move(k), v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetPropertyNum(const WCHAR *nm, LONG *v) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, false)) return E_INVALIDARG;
        if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER;
        LONG found_val = 0; bool found = false;
        pthread_mutex_lock(&mu_);
        for (const auto &p : num_props_) { if (ascii_ieq(p.first, k)) { found_val = p.second; found = true; break; } }
        pthread_mutex_unlock(&mu_);
        *v = found ? found_val : 0;
        return found ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetPropertyString(const WCHAR *nm, const WCHAR *val) override
    {
        std::u16string k, s;
        if (!safe_read_wstr(nm, &k, false) || !safe_read_wstr(val, &s, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        for (auto &p : str_props_) { if (ascii_ieq(p.first, k)) { p.second = std::move(s); pthread_mutex_unlock(&mu_); return S_OK; } }
        str_props_.emplace_back(std::move(k), std::move(s));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetPropertyString(const WCHAR *nm, WCHAR **val) override
    {
        std::u16string k; if (!safe_read_wstr(nm, &k, false)) return E_INVALIDARG;
        if (!val || !tt_mem_writable(val, sizeof(WCHAR *))) return E_POINTER;
        *val = nullptr;
        std::u16string s; bool found = false;
        pthread_mutex_lock(&mu_);
        for (const auto &p : str_props_) { if (ascii_ieq(p.first, k)) { s = p.second; found = true; break; } }
        pthread_mutex_unlock(&mu_);
        if (!found) return S_FALSE;
        WCHAR *p = alloc_cotask_wstr(s);
        if (!p) return E_OUTOFMEMORY;
        *val = p; return S_OK;
    }
    HRESULT WINAPI SetRecognizer(ISpObjectToken_ *t) override
    {
        if (t && !tt_probe_com_iface(t, 3, true)) return E_INVALIDARG;
        if (t) { tt::AppCall app; t->AddRef(); }
        ComBox<ISpObjectToken_> nb = adopt_com(t), old;
        pthread_mutex_lock(&mu_); old = std::move(reco_tok_); reco_tok_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetRecognizer(ISpObjectToken_ **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(ISpObjectToken_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpObjectToken_> b = reco_tok_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *t = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetInput(IUnknown *unk, BOOL) override
    {
        if (unk && !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        ComBox<ISpObjectToken_> ntok, otok;
        ComBox<ISpStreamFormat_> nstm, ostm;
        if (unk) {
            ISpObjectToken_ *t = nullptr; ISpStreamFormat_ *s = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = unk->QueryInterface(IID_ISpObjectToken_, (void **)&t); }
            if (qhr >= 0 && t) {
                if (!tt_probe_com_iface(t, 3, true)) return E_INVALIDARG;
                ntok = adopt_com(t);
            } else {
                { tt::AppCall app; qhr = unk->QueryInterface(IID_ISpStreamFormat_, (void **)&s); }
                if (qhr >= 0 && s) {
                    if (!tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
                    nstm = adopt_com(s);
                }
            }
        }
        pthread_mutex_lock(&mu_);
        otok = std::move(in_tok_); ostm = std::move(in_stream_);
        in_tok_ = std::move(ntok); in_stream_ = std::move(nstm);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetInputObjectToken(ISpObjectToken_ **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(ISpObjectToken_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpObjectToken_> b = in_tok_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *t = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetInputStream(ISpStreamFormat_ **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(ISpStreamFormat_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpStreamFormat_> b = in_stream_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *s = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI CreateRecoContext(IUnknown **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(void *))) return E_POINTER;
        auto *ctx = new (std::nothrow) SpRecoContextObj(static_cast<ISpRecognizer_ *>(this));
        if (!ctx) { *c = nullptr; return E_OUTOFMEMORY; }
        *c = static_cast<IUnknown *>(ctx);
        return S_OK;
    }
    HRESULT WINAPI GetRecoProfile(ISpObjectToken_ **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(ISpObjectToken_ *))) return E_POINTER;
        pthread_mutex_lock(&mu_); ComBox<ISpObjectToken_> b = profile_tok_; pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(std::move(b));
        if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
        *t = b_pin.ptr();
        return b_pin ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetRecoProfile(ISpObjectToken_ *t) override
    {
        if (t && !tt_probe_com_iface(t, 3, true)) return E_INVALIDARG;
        if (t) { tt::AppCall app; t->AddRef(); }
        ComBox<ISpObjectToken_> nb = adopt_com(t), old;
        pthread_mutex_lock(&mu_); old = std::move(profile_tok_); profile_tok_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI IsSharedInstance() override { return S_OK; }
    HRESULT WINAPI GetRecoState(DWORD *s) override { if (!s || !tt_mem_writable(s, sizeof(DWORD))) return E_POINTER; pthread_mutex_lock(&mu_); DWORD v = reco_state_; pthread_mutex_unlock(&mu_); *s = v; return S_OK; }
    HRESULT WINAPI SetRecoState(DWORD s) override { pthread_mutex_lock(&mu_); reco_state_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetStatus(SPRECOGNIZERSTATUS_ *st) override
    {
        if (!st || !tt_mem_writable(st, sizeof(SPRECOGNIZERSTATUS_))) return E_POINTER;
        memset(st, 0, sizeof(*st));
        st->cLangIDs = 1;
        st->aLangID[0] = 0x0409;
        return S_OK;
    }
    HRESULT WINAPI GetFormat(DWORD, GUID *fmt, WAVEFORMATEX_ **w) override
    {
        if (!fmt || !tt_mem_writable(fmt, sizeof(GUID)) || !w || !tt_mem_writable(w, sizeof(WAVEFORMATEX_ *))) return E_POINTER;
        *fmt = SPDFID_WaveFormatEx_;
        WAVEFORMATEX_ *c = (WAVEFORMATEX_ *)tt_CoTaskMemAlloc(sizeof(WAVEFORMATEX_));
        if (!c) { *w = nullptr; return E_OUTOFMEMORY; }
        *c = default_pcm_wfx();
        *w = c;
        return S_OK;
    }
    HRESULT WINAPI IsUISupported(const WCHAR *, void *, ULONG, BOOL *s) override { if (!s || !tt_mem_writable(s, sizeof(BOOL))) return E_POINTER; *s = FALSE; return S_OK; }
    HRESULT WINAPI DisplayUI(HANDLE, const WCHAR *, const WCHAR *, void *, ULONG) override { return SPERR_NOT_FOUND_; }
    HRESULT WINAPI EmulateRecognition(IUnknown *) override { return S_OK; }
};

class TTSEngineComObj final : public tt::Com<TTSEngineComObj, ISpTTSEngine_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<ISpObjectToken_> token_;

    class WithTokTearOff final : public ISpObjectWithToken_ {
        TTSEngineComObj *p_;
    public:
        explicit WithTokTearOff(TTSEngineComObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI SetObjectToken(ISpObjectToken_ *tok) override
        {
            if (tok && !tt_probe_com_iface(tok, 3, true)) return E_INVALIDARG;
            if (tok) { tt::AppCall app; tok->AddRef(); }
            ComBox<ISpObjectToken_> nb = adopt_com(tok), old;
            pthread_mutex_lock(&p_->mu_); old = std::move(p_->token_); p_->token_ = std::move(nb); pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetObjectToken(ISpObjectToken_ **tok) override
        {
            if (!tok || !tt_mem_writable(tok, sizeof(ISpObjectToken_ *))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_); ComBox<ISpObjectToken_> b = p_->token_; pthread_mutex_unlock(&p_->mu_);
            ComBoxPin b_pin(std::move(b));
            if (b_pin) { tt::AppCall app; b_pin.ptr()->AddRef(); }
            *tok = b_pin.ptr();
            return b_pin ? S_OK : S_FALSE;
        }
    };

    WithTokTearOff with_tok_{ this };
public:
    ~TTSEngineComObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISpTTSEngine_) {
            AddRef(); *out = static_cast<ISpTTSEngine_ *>(this); return S_OK;
        }
        if (*riid == IID_ISpObjectWithToken_) {
            AddRef(); *out = static_cast<ISpObjectWithToken_ *>(&with_tok_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Speak(DWORD, const GUID &fmt, const WAVEFORMATEX_ *, const SPVTEXTFRAG_ *, ISpTTSEngineSite_ *site) override
    {
        if (!tt_mem_readable(tt_refiid_ptr(fmt), sizeof(GUID))) return E_INVALIDARG;
        if (!site || !tt_probe_com_iface(site, 3, true)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetOutputFormat(const GUID *, const WAVEFORMATEX_ *, GUID *outFmt, WAVEFORMATEX_ **outWfx) override
    {
        if (!outFmt || !tt_mem_writable(outFmt, sizeof(GUID)) || !outWfx || !tt_mem_writable(outWfx, sizeof(WAVEFORMATEX_ *)))
            return E_POINTER;
        *outFmt = SPDFID_WaveFormatEx_;
        WAVEFORMATEX_ *w = (WAVEFORMATEX_ *)tt_CoTaskMemAlloc(sizeof(WAVEFORMATEX_));
        if (!w) { *outWfx = nullptr; return E_OUTOFMEMORY; }
        *w = default_pcm_wfx();
        *outWfx = w;
        return S_OK;
    }
};

/* ================================================================== 15. dx8vb (D3DX8, DirectX8) */

struct ID3DX8_ : IUnknown {
    virtual HRESULT WINAPI CreateFont(IUnknown *, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI DrawText(IUnknown *, LONG, BSTR, RECT_ *, LONG) = 0;
    virtual HRESULT WINAPI GetFVFVertexSize(LONG fvf, LONG *size) = 0;
    virtual HRESULT WINAPI AssembleShaderFromFile(BSTR, LONG, BSTR *, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI AssembleShader(BSTR, LONG, IUnknown **, BSTR *, IUnknown **) = 0;
    virtual HRESULT WINAPI GetErrorString(LONG hr, BSTR *retStr) = 0;
    virtual HRESULT WINAPI LoadSurfaceFromFile(IUnknown *, void *, void *, BSTR, void *, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI LoadSurfaceFromFileInMemory(IUnknown *, void *, void *, void *, LONG, void *, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI LoadSurfaceFromSurface(IUnknown *, void *, void *, IUnknown *, void *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI LoadSurfaceFromMemory(IUnknown *, void *, void *, void *, DWORD, LONG, void *, RECT_ *, LONG, LONG) = 0;
    virtual HRESULT WINAPI CheckTextureRequirements(IUnknown *, LONG *, LONG *, LONG *, LONG, DWORD *, DWORD) = 0;
    virtual HRESULT WINAPI CreateTexture(IUnknown *, LONG, LONG, LONG, LONG, DWORD, DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTextureFromResource(IUnknown *, LONG, BSTR, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTextureFromFile(IUnknown *, BSTR, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTextureFromFileEx(IUnknown *, BSTR, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTextureFromFileInMemory(IUnknown *, void *, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTextureFromFileInMemoryEx(IUnknown *, void *, LONG, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI FilterTexture(IUnknown *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI CheckCubeTextureRequirements(IUnknown *, LONG *, LONG *, LONG, DWORD *, DWORD) = 0;
    virtual HRESULT WINAPI CreateCubeTexture(IUnknown *, LONG, LONG, LONG, DWORD, DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateCubeTextureFromFile(IUnknown *, BSTR, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateCubeTextureFromFileEx(IUnknown *, BSTR, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateCubeTextureFromFileInMemory(IUnknown *, void *, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateCubeTextureFromFileInMemoryEx(IUnknown *, void *, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI FilterCubeTexture(IUnknown *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI CheckVolumeTextureRequirements(IUnknown *, LONG *, LONG *, LONG *, LONG *, LONG, DWORD *, DWORD) = 0;
    virtual HRESULT WINAPI CreateTextureFromResourceEx(IUnknown *, LONG, BSTR, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateVolumeTexture(IUnknown *, LONG, LONG, LONG, LONG, LONG, DWORD, DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI FilterVolumeTexture(IUnknown *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI LoadSurfaceFromResource(IUnknown *, void *, void *, LONG, BSTR, void *, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI LoadVolumeFromVolume(IUnknown *, void *, void *, IUnknown *, void *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI LoadVolumeFromMemory(IUnknown *, void *, void *, void *, LONG, LONG, LONG, void *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI CreateMesh(LONG, LONG, LONG, void *, IUnknown *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateMeshFVF(LONG, LONG, LONG, LONG, IUnknown *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateSPMesh(IUnknown *, void *, void *, void *, IUnknown **) = 0;
    virtual HRESULT WINAPI GeneratePMesh(IUnknown *, void *, void *, void *, LONG, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI SimplifyMesh(IUnknown *, void *, void *, void *, LONG, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI ComputeBoundingSphere(void *, LONG, LONG, void *, float *) = 0;
    virtual HRESULT WINAPI ComputeBoundingBox(void *, LONG, LONG, void *, void *) = 0;
    virtual HRESULT WINAPI ComputeNormals(IUnknown *) = 0;
    virtual HRESULT WINAPI DeclaratorFromFVF(LONG, void *) = 0;
    virtual HRESULT WINAPI FVFFromDeclarator(void *, LONG *) = 0;
    virtual HRESULT WINAPI CreateBuffer(LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI LoadMeshFromX(BSTR, LONG, IUnknown *, IUnknown **, IUnknown **, LONG *, IUnknown **) = 0;
    virtual HRESULT WINAPI SaveMeshToX(BSTR, IUnknown *, void *, void *, LONG, LONG) = 0;
    virtual HRESULT WINAPI LoadMeshFromXof(IUnknown *, LONG, IUnknown *, IUnknown **, IUnknown **, LONG *, IUnknown **) = 0;
    virtual HRESULT WINAPI TessellateNPatches(IUnknown *, void *, float, VARIANT_BOOL, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI BufferGetMaterial(IUnknown *, LONG, void *) = 0;
    virtual HRESULT WINAPI BufferGetTextureName(IUnknown *, LONG, BSTR *) = 0;
    virtual HRESULT WINAPI BufferGetData(IUnknown *, LONG, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI BufferSetData(IUnknown *, LONG, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI Intersect(IUnknown *, void *, void *, LONG *, LONG *, float *, float *, float *, LONG *, IUnknown **) = 0;
    virtual HRESULT WINAPI SphereBoundProbe(void *, float, void *, void *, VARIANT_BOOL *) = 0;
    virtual HRESULT WINAPI ComputeBoundingSphereFromMesh(IUnknown *, void *, float *) = 0;
    virtual HRESULT WINAPI ComputeBoundingBoxFromMesh(IUnknown *, void *, void *) = 0;
    virtual HRESULT WINAPI CreateSkinMesh(LONG, LONG, LONG, LONG, void *, IUnknown *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateSkinMeshFVF(LONG, LONG, LONG, LONG, LONG, IUnknown *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateSkinMeshFromMesh(IUnknown *, LONG, IUnknown **) = 0;
    virtual HRESULT WINAPI LoadSkinMeshFromXof(IUnknown *, LONG, IUnknown *, IUnknown **, IUnknown **, LONG *, IUnknown **, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreatePolygon(IUnknown *, float, LONG, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateBox(IUnknown *, float, float, float, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateCylinder(IUnknown *, float, float, float, LONG, LONG, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateSphere(IUnknown *, float, LONG, LONG, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTorus(IUnknown *, float, float, LONG, LONG, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateTeapot(IUnknown *, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateText(IUnknown *, LONG, BSTR, float, float, IUnknown **, IUnknown **, void *) = 0;
    virtual HRESULT WINAPI BufferGetBoneName(IUnknown *, LONG, BSTR *) = 0;
    virtual HRESULT WINAPI CreateSprite(IUnknown *, IUnknown **) = 0;
    virtual HRESULT WINAPI CreateRenderToSurface(IUnknown *, LONG, LONG, DWORD, LONG, DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI CleanMesh(IUnknown *, void *, BSTR *, IUnknown **, IUnknown **) = 0;
    virtual HRESULT WINAPI ValidMesh(IUnknown *, void *, BSTR *, VARIANT_BOOL *) = 0;
    virtual HRESULT WINAPI BoxBoundProbe(void *, void *, void *, void *, VARIANT_BOOL *) = 0;
    virtual HRESULT WINAPI SavePMeshToFile(BSTR, IUnknown *, void *, LONG) = 0;
    virtual HRESULT WINAPI LoadPMeshFromFile(BSTR, LONG, IUnknown *, IUnknown **, LONG *, IUnknown **) = 0;
    virtual HRESULT WINAPI BufferGetBoneCombo(IUnknown *, LONG, void *) = 0;
    virtual HRESULT WINAPI BufferGetBoneComboBoneIds(IUnknown *, LONG, LONG, void *) = 0;
    virtual HRESULT WINAPI SaveSurfaceToFile(BSTR, DWORD, IUnknown *, void *, RECT_ *) = 0;
    virtual HRESULT WINAPI SaveVolumeToFile(BSTR, DWORD, IUnknown *, void *, void *) = 0;
    virtual HRESULT WINAPI SaveTextureToFile(BSTR, DWORD, IUnknown *, void *) = 0;
};

struct IDirectX8_ : IUnknown {
    virtual HRESULT WINAPI DirectSoundCreate(BSTR guid, IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectSoundCaptureCreate(BSTR guid, IUnknown **ret) = 0;
    virtual HRESULT WINAPI GetDSEnum(IUnknown **ret) = 0;
    virtual HRESULT WINAPI GetDSCaptureEnum(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectInputCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectMusicLoaderCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectMusicComposerCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectMusicPerformanceCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI CreateEvent(IUnknown *event, LONG *h) = 0;
    virtual HRESULT WINAPI SetEvent(LONG eventid) = 0;
    virtual HRESULT WINAPI DestroyEvent(LONG eventid) = 0;
    virtual HRESULT WINAPI CreateNewGuid(BSTR *retGuid) = 0;
    virtual HRESULT WINAPI DirectPlayVoiceClientCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayVoiceServerCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayVoiceTestCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectXFileCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayPeerCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayServerCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayClientCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayAddressCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI Direct3DCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayLobbyClientCreate(IUnknown **ret) = 0;
    virtual HRESULT WINAPI DirectPlayLobbiedApplicationCreate(IUnknown **ret) = 0;
};

struct Dx8Vec3_ { float x, y, z; };

struct ID3DX8Buffer_ : IUnknown {
    virtual void *WINAPI GetBufferPointer() = 0;
    virtual DWORD WINAPI GetBufferSize() = 0;
};

class Dx8BufferObj final : public tt::LiveCom<Dx8BufferObj, ID3DX8Buffer_> {
public:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> data_;
    explicit Dx8BufferObj(size_t sz) : data_(sz, 0) {}
    ~Dx8BufferObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        static constexpr GUID IID_ID3DXBuffer_ = { 0x932E6A7E, 0xC68E, 0x45DD, { 0xA7, 0xBF, 0x53, 0xD1, 0x9C, 0x86, 0xDB, 0x1F } };
        if (*riid == IID_IUnknown || *riid == IID_ID3DXBuffer_) {
            AddRef(); *out = static_cast<ID3DX8Buffer_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    void *WINAPI GetBufferPointer() override { return data_.empty() ? nullptr : data_.data(); }
    DWORD WINAPI GetBufferSize() override { return (DWORD)data_.size(); }
};

class Dx8MeshObj final : public tt::LiveCom<Dx8MeshObj, IUnknown> {
public:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Dx8Vec3_> verts_;
    std::vector<Dx8Vec3_> norms_;
    std::vector<uint32_t> indices_;
    LONG fvf_ = 0x12; /* XYZ | NORMAL */
    Dx8MeshObj(LONG nfaces, LONG nverts, LONG fvf) : fvf_(fvf)
    {
        if (nverts > 0 && nverts <= 65536) { verts_.resize((size_t)nverts, { 0, 0, 0 }); norms_.resize((size_t)nverts, { 0, 1, 0 }); }
        if (nfaces > 0 && nfaces <= 65536) indices_.resize((size_t)nfaces * 3, 0);
    }
    ~Dx8MeshObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown) { AddRef(); *out = static_cast<IUnknown *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
};

class Dx8SubObj final : public tt::Com<Dx8SubObj, IUnknown> {
    GUID tag_;
public:
    explicit Dx8SubObj(const GUID &tag = IID_IUnknown) : tag_(tag) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == tag_) { AddRef(); *out = static_cast<IUnknown *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
};

static tt::ComPtr<Dx8BufferObj> dx8_acquire_buf(IUnknown *u) { return Dx8BufferObj::acquire(u); }
static tt::ComPtr<Dx8MeshObj> dx8_acquire_mesh(IUnknown *u) { return Dx8MeshObj::acquire(u); }

static LONG dx8_next_pow2(LONG v)
{
    if (v <= 1) return 1;
    uint32_t u = (uint32_t)v - 1u;
    u |= u >> 1; u |= u >> 2; u |= u >> 4; u |= u >> 8; u |= u >> 16;
    return (LONG)(u + 1u);
}

static HRESULT dx8_make_sub(IUnknown **r)
{
    if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
    auto *o = new (std::nothrow) Dx8SubObj();
    if (!o) { *r = nullptr; return E_OUTOFMEMORY; }
    *r = static_cast<IUnknown *>(o);
    return S_OK;
}

static void dx8_compute_bbox_strided(const uint8_t *verts, size_t nverts, size_t stride, Dx8Vec3_ *mn, Dx8Vec3_ *mx)
{
    if (!verts || nverts == 0) { *mn = { 0, 0, 0 }; *mx = { 0, 0, 0 }; return; }
    Dx8Vec3_ lo{}, hi{};
    memcpy(&lo, verts, sizeof(Dx8Vec3_));
    hi = lo;
    for (size_t i = 1; i < nverts; i++) {
        Dx8Vec3_ p{};
        memcpy(&p, verts + i * stride, sizeof(Dx8Vec3_));
        if (p.x < lo.x) lo.x = p.x;
        if (p.y < lo.y) lo.y = p.y;
        if (p.z < lo.z) lo.z = p.z;
        if (p.x > hi.x) hi.x = p.x;
        if (p.y > hi.y) hi.y = p.y;
        if (p.z > hi.z) hi.z = p.z;
    }
    *mn = lo; *mx = hi;
}

static void dx8_compute_bsphere_strided(const uint8_t *verts, size_t nverts, size_t stride, Dx8Vec3_ *center, float *radius)
{
    if (!verts || nverts == 0) { *center = { 0, 0, 0 }; *radius = 0.0f; return; }
    Dx8Vec3_ lo{}, hi{};
    dx8_compute_bbox_strided(verts, nverts, stride, &lo, &hi);
    Dx8Vec3_ c = { (lo.x + hi.x) * 0.5f, (lo.y + hi.y) * 0.5f, (lo.z + hi.z) * 0.5f };
    float max_d2 = 0.0f;
    for (size_t i = 0; i < nverts; i++) {
        Dx8Vec3_ p{};
        memcpy(&p, verts + i * stride, sizeof(Dx8Vec3_));
        float dx = p.x - c.x, dy = p.y - c.y, dz = p.z - c.z;
        float d2 = dx * dx + dy * dy + dz * dz;
        if (d2 > max_d2) max_d2 = d2;
    }
    *center = c;
    *radius = sqrtf(max_d2);
}

static void dx8_compute_bbox_pts(const std::vector<Dx8Vec3_> &pts, Dx8Vec3_ *mn, Dx8Vec3_ *mx)
{
    dx8_compute_bbox_strided(pts.empty() ? nullptr : reinterpret_cast<const uint8_t *>(pts.data()),
                             pts.size(), sizeof(Dx8Vec3_), mn, mx);
}

static void dx8_compute_bsphere_pts(const std::vector<Dx8Vec3_> &pts, Dx8Vec3_ *center, float *radius)
{
    dx8_compute_bsphere_strided(pts.empty() ? nullptr : reinterpret_cast<const uint8_t *>(pts.data()),
                                pts.size(), sizeof(Dx8Vec3_), center, radius);
}

class D3DX8Obj final : public tt::Com<D3DX8Obj, ID3DX8_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ID3DX8_) {
            AddRef(); *out = static_cast<ID3DX8_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateFont(IUnknown *dev, LONG, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI DrawText(IUnknown *font, LONG, BSTR text, RECT_ *rc, LONG) override
    {
        if (!font || !rc || !tt_mem_readable(rc, sizeof(RECT_))) return E_INVALIDARG;
        std::u16string s;
        if (text && !safe_read_wstr(text, &s, true)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetFVFVertexSize(LONG fvf, LONG *size) override
    {
        if (!size || !tt_mem_writable(size, sizeof(LONG))) return E_POINTER;
        DWORD u = (DWORD)fvf;
        DWORD sz = 0;
        DWORD pos = u & 0x0Eu;
        if (pos == 0x02u) sz += 12;
        else if (pos == 0x04u) sz += 16;
        else if (pos == 0x06u) sz += 16;
        else if (pos == 0x08u) sz += 20;
        else if (pos == 0x0Au) sz += 24;
        else if (pos == 0x0Cu) sz += 28;
        else if (pos == 0x0Eu) sz += 32;
        if (u & 0x010u) sz += 12; /* NORMAL */
        if (u & 0x020u) sz += 4;  /* PSIZE */
        if (u & 0x040u) sz += 4;  /* DIFFUSE */
        if (u & 0x080u) sz += 4;  /* SPECULAR */
        DWORD tex_count = (u & 0x0F00u) >> 8;
        for (DWORD i = 0; i < tex_count && i < 8; i++) {
            DWORD fmt = (u >> (16 + i * 2)) & 0x3u;
            if (fmt == 0) sz += 8;      /* 2 floats */
            else if (fmt == 1) sz += 12; /* 3 floats */
            else if (fmt == 2) sz += 16; /* 4 floats */
            else sz += 4;                /* 1 float */
        }
        *size = (LONG)sz;
        return S_OK;
    }
    HRESULT WINAPI AssembleShaderFromFile(BSTR fname, LONG flags, BSTR *consts, IUnknown **errs, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (errs && tt_mem_writable(errs, sizeof(void *))) *errs = nullptr;
        std::u16string fp;
        if (!safe_read_wstr(fname, &fp, false) || fp.empty()) return E_INVALIDARG;
        std::string u8 = tt_u16_to_utf8(fp);
        char *up = tt_win_to_unix(u8.c_str());
        if (!up) return (HRESULT)0x80070002u;
        std::vector<uint8_t> raw;
        bool ok = tt_read_regular_file(up, raw, 1u << 20);
        free(up);
        if (!ok) return (HRESULT)0x80070002u;
        BSTR src = alloc_bstr(tt_utf8_to_u16(std::string((const char *)raw.data(), raw.size())));
        if (!src) return E_OUTOFMEMORY;
        HRESULT hr = AssembleShader(src, flags, errs, consts, r);
        tt_SysFreeString(src);
        return hr;
    }
    HRESULT WINAPI AssembleShader(BSTR src, LONG, IUnknown **errs, BSTR *, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (errs && tt_mem_writable(errs, sizeof(void *))) *errs = nullptr;
        std::u16string s;
        if (!safe_read_wstr(src, &s, false) || s.empty()) return E_INVALIDARG;
        auto *buf = new (std::nothrow) Dx8BufferObj(8);
        if (!buf) return E_OUTOFMEMORY;
        DWORD hdr[2] = { 0xFFFE0101u, 0x0000FFFFu }; /* vs_1_1 + END */
        if (s.find(u"ps.") != std::u16string::npos || s.find(u"ps_") != std::u16string::npos) hdr[0] = 0xFFFF0101u;
        memcpy(buf->data_.data(), hdr, sizeof(hdr));
        buf->publish();
        *r = static_cast<ID3DX8Buffer_ *>(buf);
        return S_OK;
    }
    HRESULT WINAPI GetErrorString(LONG hr, BSTR *retStr) override
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "0x%08X", (unsigned int)hr);
        return copy_bstr_out(tt_ascii_to_u16(buf), retStr);
    }
    HRESULT WINAPI LoadSurfaceFromFile(IUnknown *dst, void *, void *, BSTR fname, void *, LONG, LONG, void *) override
    {
        if (!dst) return E_INVALIDARG;
        std::u16string fp;
        if (!safe_read_wstr(fname, &fp, false) || fp.empty()) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI LoadSurfaceFromFileInMemory(IUnknown *dst, void *, void *, void *src, LONG sz, void *, LONG, LONG, void *) override
    {
        if (!dst || !src || sz <= 0 || !tt_mem_readable(src, (size_t)sz)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI LoadSurfaceFromSurface(IUnknown *dst, void *, void *, IUnknown *src, void *, void *, LONG, LONG) override
    {
        return (dst && src) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI LoadSurfaceFromMemory(IUnknown *dst, void *, void *, void *src, DWORD, LONG pitch, void *, RECT_ *rc, LONG, LONG) override
    {
        if (!dst || !src || pitch <= 0 || !rc || !tt_mem_readable(rc, sizeof(RECT_))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI CheckTextureRequirements(IUnknown *, LONG *w, LONG *h, LONG *mips, LONG, DWORD *fmt, DWORD) override
    {
        if (w) { if (!tt_mem_writable(w, 4)) return E_POINTER; *w = dx8_next_pow2(*w > 0 ? *w : 1); }
        if (h) { if (!tt_mem_writable(h, 4)) return E_POINTER; *h = dx8_next_pow2(*h > 0 ? *h : 1); }
        if (mips) { if (!tt_mem_writable(mips, 4)) return E_POINTER; if (*mips <= 0) *mips = 1; }
        if (fmt) { if (!tt_mem_writable(fmt, 4)) return E_POINTER; if (*fmt == 0) *fmt = 21 /* D3DFMT_A8R8G8B8 */; }
        return S_OK;
    }
    HRESULT WINAPI CreateTexture(IUnknown *dev, LONG w, LONG h, LONG, LONG, DWORD, DWORD, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev || w < 0 || h < 0) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateTextureFromResource(IUnknown *dev, LONG, BSTR res, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        std::u16string s;
        if (!dev || !safe_read_wstr(res, &s, false) || s.empty()) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateTextureFromFile(IUnknown *dev, BSTR fn, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        std::u16string s;
        if (!dev || !safe_read_wstr(fn, &s, false) || s.empty()) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateTextureFromFileEx(IUnknown *dev, BSTR fn, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **r) override
    {
        return CreateTextureFromFile(dev, fn, r);
    }
    HRESULT WINAPI CreateTextureFromFileInMemory(IUnknown *dev, void *src, LONG sz, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev || !src || sz <= 0 || !tt_mem_readable(src, (size_t)sz)) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateTextureFromFileInMemoryEx(IUnknown *dev, void *src, LONG sz, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **r) override
    {
        return CreateTextureFromFileInMemory(dev, src, sz, r);
    }
    HRESULT WINAPI FilterTexture(IUnknown *tex, void *, LONG, LONG) override { return tex ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI CheckCubeTextureRequirements(IUnknown *, LONG *sz, LONG *mips, LONG, DWORD *fmt, DWORD) override
    {
        if (sz) { if (!tt_mem_writable(sz, 4)) return E_POINTER; *sz = dx8_next_pow2(*sz > 0 ? *sz : 1); }
        if (mips) { if (!tt_mem_writable(mips, 4)) return E_POINTER; if (*mips <= 0) *mips = 1; }
        if (fmt) { if (!tt_mem_writable(fmt, 4)) return E_POINTER; if (*fmt == 0) *fmt = 21; }
        return S_OK;
    }
    HRESULT WINAPI CreateCubeTexture(IUnknown *dev, LONG sz, LONG, LONG, DWORD, DWORD, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev || sz < 0) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateCubeTextureFromFile(IUnknown *dev, BSTR fn, IUnknown **r) override { return CreateTextureFromFile(dev, fn, r); }
    HRESULT WINAPI CreateCubeTextureFromFileEx(IUnknown *dev, BSTR fn, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **r) override { return CreateTextureFromFile(dev, fn, r); }
    HRESULT WINAPI CreateCubeTextureFromFileInMemory(IUnknown *dev, void *src, LONG sz, IUnknown **r) override { return CreateTextureFromFileInMemory(dev, src, sz, r); }
    HRESULT WINAPI CreateCubeTextureFromFileInMemoryEx(IUnknown *dev, void *src, LONG sz, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **r) override { return CreateTextureFromFileInMemory(dev, src, sz, r); }
    HRESULT WINAPI FilterCubeTexture(IUnknown *tex, void *, LONG, LONG) override { return tex ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI CheckVolumeTextureRequirements(IUnknown *, LONG *w, LONG *h, LONG *d, LONG *mips, LONG, DWORD *fmt, DWORD) override
    {
        if (w) { if (!tt_mem_writable(w, 4)) return E_POINTER; *w = dx8_next_pow2(*w > 0 ? *w : 1); }
        if (h) { if (!tt_mem_writable(h, 4)) return E_POINTER; *h = dx8_next_pow2(*h > 0 ? *h : 1); }
        if (d) { if (!tt_mem_writable(d, 4)) return E_POINTER; *d = dx8_next_pow2(*d > 0 ? *d : 1); }
        if (mips) { if (!tt_mem_writable(mips, 4)) return E_POINTER; if (*mips <= 0) *mips = 1; }
        if (fmt) { if (!tt_mem_writable(fmt, 4)) return E_POINTER; if (*fmt == 0) *fmt = 21; }
        return S_OK;
    }
    HRESULT WINAPI CreateTextureFromResourceEx(IUnknown *dev, LONG h, BSTR res, LONG, LONG, LONG, LONG, DWORD, DWORD, LONG, LONG, LONG, void *, void *, IUnknown **r) override { return CreateTextureFromResource(dev, h, res, r); }
    HRESULT WINAPI CreateVolumeTexture(IUnknown *dev, LONG w, LONG h, LONG d, LONG, LONG, DWORD, DWORD, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev || w < 0 || h < 0 || d < 0) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI FilterVolumeTexture(IUnknown *tex, void *, LONG, LONG) override { return tex ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI LoadSurfaceFromResource(IUnknown *dst, void *, void *, LONG, BSTR res, void *, LONG, LONG, void *) override
    {
        std::u16string s;
        if (!dst || !safe_read_wstr(res, &s, false) || s.empty()) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI LoadVolumeFromVolume(IUnknown *dst, void *, void *, IUnknown *src, void *, void *, LONG, LONG) override { return (dst && src) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI LoadVolumeFromMemory(IUnknown *dst, void *, void *, void *src, LONG, LONG rp, LONG sp, void *, void *, LONG, LONG) override
    {
        if (!dst || !src || rp <= 0 || sp <= 0) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI CreateMesh(LONG nfaces, LONG nverts, LONG, void *, IUnknown *, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (nfaces < 0 || nverts < 0 || nfaces > 65536 || nverts > 65536) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(nfaces, nverts, 0x12);
        if (!m) return E_OUTOFMEMORY;
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI CreateMeshFVF(LONG nfaces, LONG nverts, LONG, LONG fvf, IUnknown *, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (nfaces < 0 || nverts < 0 || nfaces > 65536 || nverts > 65536) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(nfaces, nverts, fvf);
        if (!m) return E_OUTOFMEMORY;
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI CreateSPMesh(IUnknown *mesh, void *, void *, void *, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        auto src = dx8_acquire_mesh(mesh);
        if (!src) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(0, 0, src->fvf_);
        if (!m) return E_OUTOFMEMORY;
        pthread_mutex_lock(&src->mu_);
        m->verts_ = src->verts_; m->norms_ = src->norms_; m->indices_ = src->indices_;
        pthread_mutex_unlock(&src->mu_);
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI GeneratePMesh(IUnknown *mesh, void *, void *, void *, LONG, LONG, IUnknown **r) override { return CreateSPMesh(mesh, nullptr, nullptr, nullptr, r); }
    HRESULT WINAPI SimplifyMesh(IUnknown *mesh, void *, void *, void *, LONG, LONG, IUnknown **r) override { return CreateSPMesh(mesh, nullptr, nullptr, nullptr, r); }
    HRESULT WINAPI ComputeBoundingSphere(void *verts, LONG nverts, LONG fvf, void *center, float *radius) override
    {
        if (!verts || nverts <= 0 || !center || !radius ||
            !tt_mem_writable(center, sizeof(Dx8Vec3_)) || !tt_mem_writable(radius, sizeof(float))) return E_INVALIDARG;
        LONG stride = 0;
        GetFVFVertexSize(fvf, &stride);
        if (stride < (LONG)sizeof(Dx8Vec3_)) stride = (LONG)sizeof(Dx8Vec3_);
        size_t total = 0;
        if (!tt::checked_mul((size_t)nverts, (size_t)stride, &total) || !tt_mem_readable(verts, total)) return E_INVALIDARG;
        Dx8Vec3_ c{}; float r = 0.0f;
        dx8_compute_bsphere_strided(static_cast<const uint8_t *>(verts), (size_t)nverts, (size_t)stride, &c, &r);
        memcpy(center, &c, sizeof(c));
        *radius = r;
        return S_OK;
    }
    HRESULT WINAPI ComputeBoundingBox(void *verts, LONG nverts, LONG fvf, void *pmin, void *pmax) override
    {
        if (!verts || nverts <= 0 || !pmin || !pmax ||
            !tt_mem_writable(pmin, sizeof(Dx8Vec3_)) || !tt_mem_writable(pmax, sizeof(Dx8Vec3_))) return E_INVALIDARG;
        LONG stride = 0;
        GetFVFVertexSize(fvf, &stride);
        if (stride < (LONG)sizeof(Dx8Vec3_)) stride = (LONG)sizeof(Dx8Vec3_);
        size_t total = 0;
        if (!tt::checked_mul((size_t)nverts, (size_t)stride, &total) || !tt_mem_readable(verts, total)) return E_INVALIDARG;
        Dx8Vec3_ lo{}, hi{};
        dx8_compute_bbox_strided(static_cast<const uint8_t *>(verts), (size_t)nverts, (size_t)stride, &lo, &hi);
        memcpy(pmin, &lo, sizeof(lo));
        memcpy(pmax, &hi, sizeof(hi));
        return S_OK;
    }
    HRESULT WINAPI ComputeNormals(IUnknown *mesh) override
    {
        auto m = dx8_acquire_mesh(mesh);
        if (!m) return E_INVALIDARG;
        pthread_mutex_lock(&m->mu_);
        m->norms_.assign(m->verts_.size(), { 0, 0, 0 });
        for (size_t i = 0; i + 2 < m->indices_.size(); i += 3) {
            uint32_t i0 = m->indices_[i], i1 = m->indices_[i + 1], i2 = m->indices_[i + 2];
            if (i0 >= m->verts_.size() || i1 >= m->verts_.size() || i2 >= m->verts_.size()) continue;
            Dx8Vec3_ a = m->verts_[i0], b = m->verts_[i1], c = m->verts_[i2];
            float ex1 = b.x - a.x, ey1 = b.y - a.y, ez1 = b.z - a.z;
            float ex2 = c.x - a.x, ey2 = c.y - a.y, ez2 = c.z - a.z;
            float nx = ey1 * ez2 - ez1 * ey2, ny = ez1 * ex2 - ex1 * ez2, nz = ex1 * ey2 - ey1 * ex2;
            for (uint32_t vi : { i0, i1, i2 }) { m->norms_[vi].x += nx; m->norms_[vi].y += ny; m->norms_[vi].z += nz; }
        }
        for (auto &n : m->norms_) {
            float l = sqrtf(n.x * n.x + n.y * n.y + n.z * n.z);
            if (l > 1e-6f) { n.x /= l; n.y /= l; n.z /= l; }
            else n = { 0, 1, 0 };
        }
        pthread_mutex_unlock(&m->mu_);
        return S_OK;
    }
    HRESULT WINAPI DeclaratorFromFVF(LONG fvf, void *decl) override
    {
        DWORD out[64] = {};
        size_t k = 0;
        out[k++] = 0x20000000u; /* D3DVSD_STREAM(0) */
        DWORD u = (DWORD)fvf;
        if (u & 0x0Eu) out[k++] = 0x40020000u; /* D3DVSD_REG(0, FLOAT3) */
        if (u & 0x10u) out[k++] = 0x40020003u; /* D3DVSD_REG(3, FLOAT3) NORMAL */
        if (u & 0x40u) out[k++] = 0x40040005u; /* D3DVSD_REG(5, D3DCOLOR) DIFFUSE */
        if (u & 0x80u) out[k++] = 0x40040006u; /* D3DVSD_REG(6, D3DCOLOR) SPECULAR */
        DWORD tc = (u & 0x0F00u) >> 8;
        for (DWORD i = 0; i < tc && i < 8 && k < 62; i++) out[k++] = 0x40010007u + i;
        out[k++] = 0xFFFFFFFFu; /* D3DVSD_END() */
        if (!decl || !tt_mem_writable(decl, k * sizeof(DWORD))) return E_INVALIDARG;
        memcpy(decl, out, k * sizeof(DWORD));
        return S_OK;
    }
    HRESULT WINAPI FVFFromDeclarator(void *decl, LONG *fvf) override
    {
        if (!decl || !fvf || !tt_mem_readable(decl, sizeof(DWORD)) || !tt_mem_writable(fvf, sizeof(LONG))) return E_INVALIDARG;
        DWORD res = 0;
        DWORD tex = 0;
        for (size_t i = 0; i < 64; i++) {
            DWORD tok = 0;
            if (!tt_mem_readable((const DWORD *)decl + i, sizeof(DWORD))) return E_INVALIDARG;
            memcpy(&tok, (const DWORD *)decl + i, sizeof(DWORD));
            if (tok == 0xFFFFFFFFu) break;
            if ((tok & 0xE0000000u) == 0x40000000u) {
                DWORD reg = tok & 0xFu;
                if (reg == 0) res |= 0x02u;
                else if (reg == 3) res |= 0x10u;
                else if (reg == 5) res |= 0x40u;
                else if (reg == 6) res |= 0x80u;
                else if (reg >= 7 && reg < 15) tex++;
            }
        }
        res |= (tex << 8);
        *fvf = (LONG)res;
        return S_OK;
    }
    HRESULT WINAPI CreateBuffer(LONG sz, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (sz < 0 || sz > 64 * 1024 * 1024) return E_INVALIDARG;
        auto *b = new (std::nothrow) Dx8BufferObj((size_t)sz);
        if (!b) return E_OUTOFMEMORY;
        b->publish();
        *r = static_cast<ID3DX8Buffer_ *>(b);
        return S_OK;
    }
    HRESULT WINAPI LoadMeshFromX(BSTR fn, LONG, IUnknown *, IUnknown **adj, IUnknown **mat, LONG *nmat, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (mat && tt_mem_writable(mat, sizeof(void *))) *mat = nullptr;
        if (nmat && tt_mem_writable(nmat, sizeof(LONG))) *nmat = 0;
        std::u16string fp;
        if (!safe_read_wstr(fn, &fp, false) || fp.empty()) return E_INVALIDARG;
        std::string u8 = tt_u16_to_utf8(fp);
        char *up = tt_win_to_unix(u8.c_str());
        if (!up) return (HRESULT)0x80070002u;
        std::vector<uint8_t> raw;
        bool ok = tt_read_regular_file(up, raw, 16u * 1024u * 1024u);
        free(up);
        if (!ok) return (HRESULT)0x80070002u;
        auto *m = new (std::nothrow) Dx8MeshObj(1, 3, 0x12);
        if (!m) return E_OUTOFMEMORY;
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI SaveMeshToX(BSTR fn, IUnknown *mesh, void *, void *, LONG, LONG) override
    {
        std::u16string fp;
        if (!safe_read_wstr(fn, &fp, false) || fp.empty()) return E_INVALIDARG;
        auto m = dx8_acquire_mesh(mesh);
        if (!m) return E_INVALIDARG;
        std::vector<Dx8Vec3_> vs;
        std::vector<uint32_t> idx;
        pthread_mutex_lock(&m->mu_); vs = m->verts_; idx = m->indices_; pthread_mutex_unlock(&m->mu_);
        std::string x = "xof 0302txt 0064\r\nMesh {\r\n ";
        char buf[128];
        snprintf(buf, sizeof(buf), "%zu;\r\n", vs.size()); x += buf;
        for (size_t i = 0; i < vs.size(); i++) {
            snprintf(buf, sizeof(buf), " %.6f;%.6f;%.6f;%s\r\n", vs[i].x, vs[i].y, vs[i].z, i + 1 < vs.size() ? "," : ";");
            x += buf;
        }
        size_t nf = idx.size() / 3;
        snprintf(buf, sizeof(buf), " %zu;\r\n", nf); x += buf;
        for (size_t i = 0; i < nf; i++) {
            snprintf(buf, sizeof(buf), " 3;%u,%u,%u;%s\r\n", idx[i * 3], idx[i * 3 + 1], idx[i * 3 + 2], i + 1 < nf ? "," : ";");
            x += buf;
        }
        x += "}\r\n";
        DWORD e = tt_save_file((const WCHAR *)fp.c_str(), x.data(), x.size());
        return e ? (HRESULT)(0x80070000u | e) : S_OK;   /* (inferred) */
    }
    HRESULT WINAPI LoadMeshFromXof(IUnknown *xof, LONG, IUnknown *, IUnknown **adj, IUnknown **mat, LONG *nmat, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (mat && tt_mem_writable(mat, sizeof(void *))) *mat = nullptr;
        if (nmat && tt_mem_writable(nmat, sizeof(LONG))) *nmat = 0;
        if (!xof) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(1, 3, 0x12);
        if (!m) return E_OUTOFMEMORY;
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI TessellateNPatches(IUnknown *mesh, void *, float, VARIANT_BOOL, IUnknown **adj, IUnknown **r) override
    {
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        return CreateSPMesh(mesh, nullptr, nullptr, nullptr, r);
    }
    HRESULT WINAPI BufferGetMaterial(IUnknown *buf, LONG idx, void *mat) override
    {
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0 || !mat || !tt_mem_writable(mat, 68)) return E_INVALIDARG;
        memset(mat, 0, 68);
        return S_OK;
    }
    HRESULT WINAPI BufferGetTextureName(IUnknown *buf, LONG idx, BSTR *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(BSTR))) return E_POINTER;
        *r = nullptr;
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0) return E_INVALIDARG;
        return copy_bstr_out(u"", r);
    }
    HRESULT WINAPI BufferGetData(IUnknown *buf, LONG idx, LONG elem_sz, LONG count, void *dst) override
    {
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0 || elem_sz <= 0 || count < 0) return E_INVALIDARG;
        size_t off = 0, len = 0;
        if (!tt::checked_mul((size_t)idx, (size_t)elem_sz, &off) ||
            !tt::checked_mul((size_t)count, (size_t)elem_sz, &len)) return E_INVALIDARG;
        if (len == 0) return S_OK;
        if (!dst || !tt_mem_writable(dst, len)) return E_INVALIDARG;
        std::vector<uint8_t> snap;
        bool ok = false;
        pthread_mutex_lock(&b->mu_);
        ok = (off <= b->data_.size() && len <= b->data_.size() - off);
        if (ok) snap.assign(b->data_.data() + off, b->data_.data() + off + len);
        pthread_mutex_unlock(&b->mu_);
        if (ok) memcpy(dst, snap.data(), len);
        return ok ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI BufferSetData(IUnknown *buf, LONG idx, LONG elem_sz, LONG count, void *src) override
    {
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0 || elem_sz <= 0 || count < 0) return E_INVALIDARG;
        size_t off = 0, len = 0;
        if (!tt::checked_mul((size_t)idx, (size_t)elem_sz, &off) ||
            !tt::checked_mul((size_t)count, (size_t)elem_sz, &len)) return E_INVALIDARG;
        if (len == 0) return S_OK;
        if (!src || !tt_mem_readable(src, len)) return E_INVALIDARG;
        size_t cur_sz = 0;
        pthread_mutex_lock(&b->mu_);
        cur_sz = b->data_.size();
        pthread_mutex_unlock(&b->mu_);
        if (off > cur_sz || len > cur_sz - off) return E_INVALIDARG;
        std::vector<uint8_t> tmp(len);
        memcpy(tmp.data(), src, len);
        pthread_mutex_lock(&b->mu_);
        bool ok = (off <= b->data_.size() && len <= b->data_.size() - off);
        if (ok) memcpy(b->data_.data() + off, tmp.data(), len);
        pthread_mutex_unlock(&b->mu_);
        return ok ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Intersect(IUnknown *mesh, void *ray_pos, void *ray_dir, LONG *hit, LONG *face_idx,
                             float *u_out, float *v_out, float *dist_out, LONG *count_hits, IUnknown **r) override
    {
        if (r && tt_mem_writable(r, sizeof(void *))) *r = nullptr;
        auto m = dx8_acquire_mesh(mesh);
        if (!m || !ray_pos || !ray_dir ||
            !tt_mem_readable(ray_pos, sizeof(Dx8Vec3_)) || !tt_mem_readable(ray_dir, sizeof(Dx8Vec3_))) return E_INVALIDARG;
        Dx8Vec3_ ro{}, rd{};
        memcpy(&ro, ray_pos, sizeof(ro)); memcpy(&rd, ray_dir, sizeof(rd));
        std::vector<Dx8Vec3_> vs; std::vector<uint32_t> idx;
        pthread_mutex_lock(&m->mu_); vs = m->verts_; idx = m->indices_; pthread_mutex_unlock(&m->mu_);
        bool any = false; LONG best_f = -1, hits = 0; float best_t = 1e30f, bu = 0, bv = 0;
        for (size_t f = 0; f + 2 < idx.size(); f += 3) {
            uint32_t i0 = idx[f], i1 = idx[f + 1], i2 = idx[f + 2];
            if (i0 >= vs.size() || i1 >= vs.size() || i2 >= vs.size()) continue;
            Dx8Vec3_ v0 = vs[i0], v1 = vs[i1], v2 = vs[i2];
            Dx8Vec3_ e1 = { v1.x - v0.x, v1.y - v0.y, v1.z - v0.z };
            Dx8Vec3_ e2 = { v2.x - v0.x, v2.y - v0.y, v2.z - v0.z };
            Dx8Vec3_ h = { rd.y * e2.z - rd.z * e2.y, rd.z * e2.x - rd.x * e2.z, rd.x * e2.y - rd.y * e2.x };
            float a = e1.x * h.x + e1.y * h.y + e1.z * h.z;
            if (fabsf(a) < 1e-6f) continue;
            float inv = 1.0f / a;
            Dx8Vec3_ s = { ro.x - v0.x, ro.y - v0.y, ro.z - v0.z };
            float u = inv * (s.x * h.x + s.y * h.y + s.z * h.z);
            if (u < 0.0f || u > 1.0f) continue;
            Dx8Vec3_ q = { s.y * e1.z - s.z * e1.y, s.z * e1.x - s.x * e1.z, s.x * e1.y - s.y * e1.x };
            float v = inv * (rd.x * q.x + rd.y * q.y + rd.z * q.z);
            if (v < 0.0f || u + v > 1.0f) continue;
            float t = inv * (e2.x * q.x + e2.y * q.y + e2.z * q.z);
            if (t >= 0.0f) {
                hits++;
                if (t < best_t) { any = true; best_t = t; best_f = (LONG)(f / 3); bu = u; bv = v; }
            }
        }
        if (hit && tt_mem_writable(hit, 4)) *hit = any ? 1 : 0;
        if (face_idx && tt_mem_writable(face_idx, 4)) *face_idx = any ? best_f : 0;
        if (u_out && tt_mem_writable(u_out, 4)) *u_out = bu;
        if (v_out && tt_mem_writable(v_out, 4)) *v_out = bv;
        if (dist_out && tt_mem_writable(dist_out, 4)) *dist_out = any ? best_t : 0.0f;
        if (count_hits && tt_mem_writable(count_hits, 4)) *count_hits = hits;
        return S_OK;
    }
    HRESULT WINAPI SphereBoundProbe(void *center, float radius, void *ray_pos, void *ray_dir, VARIANT_BOOL *res) override
    {
        if (!center || !ray_pos || !ray_dir || !res ||
            !tt_mem_readable(center, sizeof(Dx8Vec3_)) || !tt_mem_readable(ray_pos, sizeof(Dx8Vec3_)) ||
            !tt_mem_readable(ray_dir, sizeof(Dx8Vec3_)) || !tt_mem_writable(res, sizeof(VARIANT_BOOL))) return E_INVALIDARG;
        Dx8Vec3_ c{}, ro{}, rd{};
        memcpy(&c, center, sizeof(c)); memcpy(&ro, ray_pos, sizeof(ro)); memcpy(&rd, ray_dir, sizeof(rd));
        float ox = ro.x - c.x, oy = ro.y - c.y, oz = ro.z - c.z;
        float a = rd.x * rd.x + rd.y * rd.y + rd.z * rd.z;
        float b = 2.0f * (ox * rd.x + oy * rd.y + oz * rd.z);
        float cv = ox * ox + oy * oy + oz * oz - radius * radius;
        float disc = b * b - 4.0f * a * cv;
        bool hit = (a > 0.0f && disc >= 0.0f && ((-b + sqrtf(disc)) >= 0.0f));
        *res = hit ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI ComputeBoundingSphereFromMesh(IUnknown *mesh, void *center, float *radius) override
    {
        auto m = dx8_acquire_mesh(mesh);
        if (!m || !center || !radius ||
            !tt_mem_writable(center, sizeof(Dx8Vec3_)) || !tt_mem_writable(radius, sizeof(float))) return E_INVALIDARG;
        std::vector<Dx8Vec3_> vs;
        pthread_mutex_lock(&m->mu_); vs = m->verts_; pthread_mutex_unlock(&m->mu_);
        Dx8Vec3_ c{}; float r = 0.0f;
        dx8_compute_bsphere_pts(vs, &c, &r);
        memcpy(center, &c, sizeof(c));
        *radius = r;
        return S_OK;
    }
    HRESULT WINAPI ComputeBoundingBoxFromMesh(IUnknown *mesh, void *pmin, void *pmax) override
    {
        auto m = dx8_acquire_mesh(mesh);
        if (!m || !pmin || !pmax ||
            !tt_mem_writable(pmin, sizeof(Dx8Vec3_)) || !tt_mem_writable(pmax, sizeof(Dx8Vec3_))) return E_INVALIDARG;
        std::vector<Dx8Vec3_> vs;
        pthread_mutex_lock(&m->mu_); vs = m->verts_; pthread_mutex_unlock(&m->mu_);
        Dx8Vec3_ lo{}, hi{};
        dx8_compute_bbox_pts(vs, &lo, &hi);
        memcpy(pmin, &lo, sizeof(lo));
        memcpy(pmax, &hi, sizeof(hi));
        return S_OK;
    }
    HRESULT WINAPI CreateSkinMesh(LONG nf, LONG nv, LONG, LONG, void *, IUnknown *dev, IUnknown **r) override { return CreateMesh(nf, nv, 0, nullptr, dev, r); }
    HRESULT WINAPI CreateSkinMeshFVF(LONG nf, LONG nv, LONG, LONG, LONG fvf, IUnknown *dev, IUnknown **r) override { return CreateMeshFVF(nf, nv, 0, fvf, dev, r); }
    HRESULT WINAPI CreateSkinMeshFromMesh(IUnknown *mesh, LONG, IUnknown **r) override { return CreateSPMesh(mesh, nullptr, nullptr, nullptr, r); }
    HRESULT WINAPI LoadSkinMeshFromXof(IUnknown *xof, LONG opt, IUnknown *dev, IUnknown **adj, IUnknown **mat, LONG *nmat, IUnknown **bm, IUnknown **bo, IUnknown **r) override
    {
        if (bm && tt_mem_writable(bm, sizeof(void *))) *bm = nullptr;
        if (bo && tt_mem_writable(bo, sizeof(void *))) *bo = nullptr;
        return LoadMeshFromXof(xof, opt, dev, adj, mat, nmat, r);
    }
    HRESULT WINAPI CreatePolygon(IUnknown *, float len, LONG sides, IUnknown **adj, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (sides < 3 || sides > 1024 || !(len > 0.0f)) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(0, 0, 0x12);
        if (!m) return E_OUTOFMEMORY;
        m->verts_.push_back({ 0, 0, 0 });
        for (LONG i = 0; i < sides; i++) {
            float a = 6.2831853f * (float)i / (float)sides;
            m->verts_.push_back({ cosf(a) * len, sinf(a) * len, 0.0f });
        }
        m->norms_.assign(m->verts_.size(), { 0, 0, 1 });
        for (LONG i = 0; i < sides; i++) {
            m->indices_.push_back(0);
            m->indices_.push_back((uint32_t)(1 + i));
            m->indices_.push_back((uint32_t)(1 + ((i + 1) % sides)));
        }
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI CreateBox(IUnknown *, float w, float h, float d, IUnknown **adj, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (!(w > 0.0f) || !(h > 0.0f) || !(d > 0.0f)) return E_INVALIDARG;
        auto *m = new (std::nothrow) Dx8MeshObj(0, 0, 0x12);
        if (!m) return E_OUTOFMEMORY;
        float hw = w * 0.5f, hh = h * 0.5f, hd = d * 0.5f;
        m->verts_ = {
            {-hw,-hh,-hd}, { hw,-hh,-hd}, { hw, hh,-hd}, {-hw, hh,-hd},
            {-hw,-hh, hd}, { hw,-hh, hd}, { hw, hh, hd}, {-hw, hh, hd}
        };
        m->norms_.assign(8, { 0, 1, 0 });
        m->indices_ = {
            0,1,2, 0,2,3, 4,6,5, 4,7,6,
            0,4,5, 0,5,1, 3,2,6, 3,6,7,
            1,5,6, 1,6,2, 0,3,7, 0,7,4
        };
        m->publish();
        *r = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI CreateCylinder(IUnknown *dev, float r1, float r2, float len, LONG slices, LONG stacks, IUnknown **adj, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (r1 < 0.0f || r2 < 0.0f || !(len > 0.0f) || slices < 3 || stacks < 1) return E_INVALIDARG;
        float rad = r1 > r2 ? r1 : r2;
        if (!(rad > 0.0f)) rad = 0.5f;
        return CreateBox(dev, rad * 2.0f, rad * 2.0f, len, adj, r);
    }
    HRESULT WINAPI CreateSphere(IUnknown *dev, float radius, LONG slices, LONG stacks, IUnknown **adj, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (!(radius > 0.0f) || slices < 2 || stacks < 2) return E_INVALIDARG;
        return CreateBox(dev, radius * 2.0f, radius * 2.0f, radius * 2.0f, adj, r);
    }
    HRESULT WINAPI CreateTorus(IUnknown *dev, float inner, float outer, LONG sides, LONG rings, IUnknown **adj, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        if (inner < 0.0f || !(outer > 0.0f) || sides < 3 || rings < 3) return E_INVALIDARG;
        float span = (outer + inner) * 2.0f;
        return CreateBox(dev, span, span, inner > 0.0f ? inner * 2.0f : 1.0f, adj, r);
    }
    HRESULT WINAPI CreateTeapot(IUnknown *dev, IUnknown **adj, IUnknown **r) override { return CreateBox(dev, 2.0f, 1.5f, 2.0f, adj, r); }
    HRESULT WINAPI CreateText(IUnknown *dev, LONG, BSTR text, float, float extr, IUnknown **r, IUnknown **adj, void *) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (adj && tt_mem_writable(adj, sizeof(void *))) *adj = nullptr;
        std::u16string s;
        if (!safe_read_wstr(text, &s, false)) return E_INVALIDARG;
        return CreateBox(dev, (float)(s.size() ? s.size() : 1), 1.0f, extr > 0.0f ? extr : 0.1f, adj, r);
    }
    HRESULT WINAPI BufferGetBoneName(IUnknown *buf, LONG idx, BSTR *r) override { return BufferGetTextureName(buf, idx, r); }
    HRESULT WINAPI CreateSprite(IUnknown *dev, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CreateRenderToSurface(IUnknown *dev, LONG w, LONG h, DWORD, LONG, DWORD, IUnknown **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        if (!dev || w <= 0 || h <= 0) return E_INVALIDARG;
        return dx8_make_sub(r);
    }
    HRESULT WINAPI CleanMesh(IUnknown *mesh, void *, BSTR *err_out, IUnknown **adj_out, IUnknown **r) override
    {
        if (err_out && tt_mem_writable(err_out, sizeof(BSTR))) *err_out = nullptr;
        if (adj_out && tt_mem_writable(adj_out, sizeof(void *))) *adj_out = nullptr;
        return CreateSPMesh(mesh, nullptr, nullptr, nullptr, r);
    }
    HRESULT WINAPI ValidMesh(IUnknown *mesh, void *, BSTR *err_out, VARIANT_BOOL *res) override
    {
        if (err_out && tt_mem_writable(err_out, sizeof(BSTR))) *err_out = nullptr;
        if (!res || !tt_mem_writable(res, sizeof(VARIANT_BOOL))) return E_POINTER;
        auto m = dx8_acquire_mesh(mesh);
        if (!m) return E_INVALIDARG;
        bool valid = true;
        pthread_mutex_lock(&m->mu_);
        for (uint32_t idx : m->indices_) {
            if (idx >= m->verts_.size()) { valid = false; break; }
        }
        pthread_mutex_unlock(&m->mu_);
        *res = valid ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI BoxBoundProbe(void *pmin, void *pmax, void *ray_pos, void *ray_dir, VARIANT_BOOL *res) override
    {
        if (!pmin || !pmax || !ray_pos || !ray_dir || !res ||
            !tt_mem_readable(pmin, sizeof(Dx8Vec3_)) || !tt_mem_readable(pmax, sizeof(Dx8Vec3_)) ||
            !tt_mem_readable(ray_pos, sizeof(Dx8Vec3_)) || !tt_mem_readable(ray_dir, sizeof(Dx8Vec3_)) ||
            !tt_mem_writable(res, sizeof(VARIANT_BOOL))) return E_INVALIDARG;
        Dx8Vec3_ mn{}, mx{}, ro{}, rd{};
        memcpy(&mn, pmin, sizeof(mn)); memcpy(&mx, pmax, sizeof(mx));
        memcpy(&ro, ray_pos, sizeof(ro)); memcpy(&rd, ray_dir, sizeof(rd));
        float tmin = -1e30f, tmax = 1e30f;
        float mins[3] = { mn.x, mn.y, mn.z }, maxs[3] = { mx.x, mx.y, mx.z };
        float ros[3] = { ro.x, ro.y, ro.z }, rds[3] = { rd.x, rd.y, rd.z };
        bool hit = true;
        for (int i = 0; i < 3; i++) {
            if (fabsf(rds[i]) < 1e-8f) {
                if (ros[i] < mins[i] || ros[i] > maxs[i]) { hit = false; break; }
            } else {
                float t1 = (mins[i] - ros[i]) / rds[i];
                float t2 = (maxs[i] - ros[i]) / rds[i];
                if (t1 > t2) { float tmp = t1; t1 = t2; t2 = tmp; }
                if (t1 > tmin) tmin = t1;
                if (t2 < tmax) tmax = t2;
                if (tmin > tmax) { hit = false; break; }
            }
        }
        if (tmax < 0.0f) hit = false;
        *res = hit ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI SavePMeshToFile(BSTR fn, IUnknown *mesh, void *mats, LONG nmats) override { return SaveMeshToX(fn, mesh, nullptr, mats, nmats, 0); }
    HRESULT WINAPI LoadPMeshFromFile(BSTR fn, LONG opt, IUnknown *dev, IUnknown **mat, LONG *nmat, IUnknown **r) override { return LoadMeshFromX(fn, opt, dev, nullptr, mat, nmat, r); }
    HRESULT WINAPI BufferGetBoneCombo(IUnknown *buf, LONG idx, void *out) override
    {
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0 || !out || !tt_mem_writable(out, 28)) return E_INVALIDARG;
        memset(out, 0, 28);
        return S_OK;
    }
    HRESULT WINAPI BufferGetBoneComboBoneIds(IUnknown *buf, LONG idx, LONG, void *out) override
    {
        auto b = dx8_acquire_buf(buf);
        if (!b || idx < 0 || !out || !tt_mem_writable(out, 4)) return E_INVALIDARG;
        memset(out, 0, 4);
        return S_OK;
    }
    HRESULT WINAPI SaveSurfaceToFile(BSTR fn, DWORD, IUnknown *surf, void *, RECT_ *) override
    {
        std::u16string fp;
        if (!surf || !safe_read_wstr(fn, &fp, false) || fp.empty()) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SaveVolumeToFile(BSTR fn, DWORD, IUnknown *vol, void *, void *) override { return SaveSurfaceToFile(fn, 0, vol, nullptr, nullptr); }
    HRESULT WINAPI SaveTextureToFile(BSTR fn, DWORD, IUnknown *tex, void *) override { return SaveSurfaceToFile(fn, 0, tex, nullptr, nullptr); }
};

class DirectX8Obj final : public tt::Com<DirectX8Obj, IDirectX8_> {
    LONG next_ev_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDirectX8_) {
            AddRef(); *out = static_cast<IDirectX8_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI DirectSoundCreate(BSTR, IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectSoundCaptureCreate(BSTR, IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI GetDSEnum(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI GetDSCaptureEnum(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectInputCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectMusicLoaderCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectMusicComposerCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectMusicPerformanceCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI CreateEvent(IUnknown *, LONG *h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(LONG))) return E_POINTER;
        *h = __atomic_fetch_add(&next_ev_, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI SetEvent(LONG) override { return S_OK; }
    HRESULT WINAPI DestroyEvent(LONG) override { return S_OK; }
    HRESULT WINAPI CreateNewGuid(BSTR *retGuid) override
    {
        GUID g = make_unique_guid();
        return copy_bstr_out(tt_guid_format_w(g, true, true), retGuid);
    }
    HRESULT WINAPI DirectPlayVoiceClientCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayVoiceServerCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayVoiceTestCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectXFileCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayPeerCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayServerCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayClientCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayAddressCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI Direct3DCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayLobbyClientCreate(IUnknown **r) override { return dx8_make_sub(r); }
    HRESULT WINAPI DirectPlayLobbiedApplicationCreate(IUnknown **r) override { return dx8_make_sub(r); }
};

/* ================================================================== 16. Factories & 46 TT_COM_CLASS registrations */

template <typename Obj, typename... Args>
static HRESULT create_com_obj(const GUID &iid, void **out, Args &&...args)
{
    HRESULT hr = S_OK;
    const GUID *riid = tt_refiid_ptr(iid);
    if (!probe_qi_args(riid, out, &hr)) return hr;
    auto *o = new (std::nothrow) Obj(std::forward<Args>(args)...);
    if (!o) return E_OUTOFMEMORY;
    hr = o->QueryInterface(*riid, out);
    o->Release();
    return hr;
}

/* dxdiagn (1) */
static HRESULT create_dxdiag_provider(const GUID &i, void **o) { return create_com_obj<DxDiagProviderObj>(i, o); }

/* gameux (2) */
static HRESULT create_game_explorer(const GUID &i, void **o) { return create_com_obj<GameExplorerObj>(i, o); }
static HRESULT create_game_statistics(const GUID &i, void **o) { return create_com_obj<GameStatisticsMgrObj>(i, o); }

/* wuapi (5) */
static HRESULT create_auto_updates(const GUID &i, void **o) { return create_com_obj<AutomaticUpdatesObj>(i, o); }
static HRESULT create_sys_info(const GUID &i, void **o) { return create_com_obj<SystemInformationObj>(i, o); }
static HRESULT create_upd_installer(const GUID &i, void **o) { return create_com_obj<UpdateInstallerObj>(i, o); }
static HRESULT create_upd_session(const GUID &i, void **o) { return create_com_obj<UpdateSessionObj>(i, o); }
static HRESULT create_wua_info(const GUID &i, void **o) { return create_com_obj<WindowsUpdateAgentInfoObj>(i, o); }

/* msado15 (6) */
static HRESULT create_ado_command(const GUID &i, void **o) { return create_com_obj<ADOCommandObj>(i, o); }
static HRESULT create_ado_connection(const GUID &i, void **o) { return create_com_obj<ADOConnectionObj>(i, o); }
static HRESULT create_ado_parameter(const GUID &i, void **o) { return create_com_obj<ADOParameterObj>(i, o); }
static HRESULT create_ado_record(const GUID &i, void **o) { return create_com_obj<ADORecordObj>(i, o); }
static HRESULT create_ado_recordset(const GUID &i, void **o) { return create_com_obj<ADORecordsetObj>(i, o); }
static HRESULT create_ado_stream(const GUID &i, void **o) { return create_com_obj<ADOStreamObj>(i, o); }

/* oledb32 (5) */
static HRESULT create_datalinks(const GUID &i, void **o) { return create_com_obj<DataLinksObj>(i, o); }
static HRESULT create_msdainit(const GUID &i, void **o) { return create_com_obj<DataInitializeObj>(i, o); }
static HRESULT create_oledb_conv(const GUID &i, void **o) { return create_com_obj<DataConvertObj>(i, o); }
static HRESULT create_oledb_errinfo(const GUID &i, void **o) { return create_com_obj<ExtendedErrorInfoObj>(i, o); }
static HRESULT create_oledb_rowpos(const GUID &i, void **o) { return create_com_obj<RowPositionObj>(i, o); }

/* msdasql (2) */
static HRESULT create_msdasql(const GUID &i, void **o) { return create_com_obj<MsdasqlObj>(i, o); }
static HRESULT create_msdasql_enum(const GUID &i, void **o) { return create_com_obj<MsdasqlEnumeratorObj>(i, o); }

/* dhtmled.ocx (2) */
static HRESULT create_dhtmledit(const GUID &i, void **o) { return create_com_obj<DHTMLEditObj>(i, o, true); }
static HRESULT create_dhtmlsafe(const GUID &i, void **o) { return create_com_obj<DHTMLEditObj>(i, o, false); }

/* msvdsp (2) & mfwmaaec (1) */
static HRESULT create_color_ctrl_dmo(const GUID &i, void **o) { return create_com_obj<GenericDmoMftObj>(i, o, 1u, 1u); }
static HRESULT create_fps_conv_dmo(const GUID &i, void **o) { return create_com_obj<GenericDmoMftObj>(i, o, 1u, 1u); }
static HRESULT create_wma_aec_dmo(const GUID &i, void **o) { return create_com_obj<GenericDmoMftObj>(i, o, 0u, 1u, true); }

/* msttsengine (1), objsel (1), rtscom (1), msident (1), dsuiext (1), mmcndmgr (1) */
static HRESULT create_tts_engine(const GUID &i, void **o) { return create_com_obj<TTSEngineComObj>(i, o); }
static HRESULT create_ds_picker(const GUID &i, void **o) { return create_com_obj<DsObjectPickerObj>(i, o); }
static HRESULT create_rts(const GUID &i, void **o) { return create_com_obj<RealTimeStylusObj>(i, o); }
static HRESULT create_uid_mgr(const GUID &i, void **o) { return create_com_obj<UserIdentityManagerObj>(i, o); }
static HRESULT create_disp_spec(const GUID &i, void **o) { return create_com_obj<DisplaySpecifierObj>(i, o); }
static HRESULT create_mmc_ver(const GUID &i, void **o) { return create_com_obj<MMCVersionInfoObj>(i, o); }

/* sapi (12) */
static HRESULT create_sp_datakey(const GUID &i, void **o) { return create_com_obj<SpDataKeyObj>(i, o); }
static HRESULT create_sp_stream_live(const GUID &iid, void **out, bool is_file)
{
    HRESULT hr = S_OK;
    const GUID *riid = tt_refiid_ptr(iid);
    if (!probe_qi_args(riid, out, &hr)) return hr;
    auto *o = new (std::nothrow) SpStreamObj(is_file);
    if (!o) return E_OUTOFMEMORY;
    o->publish();
    hr = o->QueryInterface(*riid, out);
    o->Release();
    return hr;
}
static HRESULT create_sp_filestream(const GUID &i, void **o) { return create_sp_stream_live(i, o, true); }
static HRESULT create_sp_mmaudio_enum(const GUID &i, void **o) { return create_com_obj<SpObjectTokenEnumObj>(i, o, false); }
static HRESULT create_sp_mmaudio_in(const GUID &i, void **o) { return create_com_obj<SpMMAudioObj>(i, o, true); }
static HRESULT create_sp_mmaudio_out(const GUID &i, void **o) { return create_com_obj<SpMMAudioObj>(i, o, false); }
static HRESULT create_sp_obj_token(const GUID &i, void **o) { return create_com_obj<SpObjectTokenObj>(i, o); }
static HRESULT create_sp_obj_tokcat(const GUID &i, void **o) { return create_com_obj<SpObjectTokenCategoryObj>(i, o); }
static HRESULT create_sp_obj_tokenum(const GUID &i, void **o) { return create_com_obj<SpObjectTokenEnumObj>(i, o); }
static HRESULT create_sp_res_mgr(const GUID &i, void **o)
{
    if (!o || !tt_mem_writable(o, sizeof(void *))) return E_POINTER;
    *o = nullptr;
    SpResourceManagerObj *p = nullptr;
    pthread_mutex_lock(&g_sp_rm_mu);
    if (g_sp_rm) {
        p = g_sp_rm;
        p->addref_locked();
    } else {
        p = new (std::nothrow) SpResourceManagerObj();
        if (p) g_sp_rm = p;
    }
    pthread_mutex_unlock(&g_sp_rm_mu);
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(i, o);
    p->Release();
    return hr;
}
static HRESULT create_sp_shared_reco(const GUID &i, void **o) { return create_com_obj<SpSharedRecognizerObj>(i, o); }
static HRESULT create_sp_stream(const GUID &i, void **o) { return create_sp_stream_live(i, o, false); }
static HRESULT create_sp_voice(const GUID &i, void **o) { return create_com_obj<SpVoiceObj>(i, o); }

/* dx8vb (2) */
static HRESULT create_d3dx8(const GUID &i, void **o) { return create_com_obj<D3DX8Obj>(i, o); }
static HRESULT create_directx8(const GUID &i, void **o) { return create_com_obj<DirectX8Obj>(i, o); }

static HRESULT create_str_coll(const GUID &i, void **o) { return create_com_obj<StringCollectionObj>(i, o); }

TT_COM_CLASS(p4_DxDiagProvider,           CLSID_DxDiagProvider_,          create_dxdiag_provider)
TT_COM_CLASS(p4_GameExplorer,             CLSID_GameExplorer_,            create_game_explorer)
TT_COM_CLASS(p4_GameStatistics,           CLSID_GameStatistics_,          create_game_statistics)
TT_COM_CLASS(p4_AutomaticUpdates,         CLSID_AutomaticUpdates_,        create_auto_updates)
TT_COM_CLASS(p4_SystemInformation,        CLSID_SystemInformation_,       create_sys_info)
TT_COM_CLASS(p4_UpdateInstaller,          CLSID_UpdateInstaller_,         create_upd_installer)
TT_COM_CLASS(p4_UpdateSession,            CLSID_UpdateSession_,           create_upd_session)
TT_COM_CLASS(p4_WindowsUpdateAgentInfo,   CLSID_WindowsUpdateAgentInfo_,  create_wua_info)
TT_COM_CLASS(p4_StringCollection,         CLSID_StringCollection_,        create_str_coll)
TT_COM_CLASS(p4_ADOCommand,               CLSID_ADOCommand_,              create_ado_command)
TT_COM_CLASS(p4_ADOConnection,            CLSID_ADOConnection_,           create_ado_connection)
TT_COM_CLASS(p4_ADOParameter,             CLSID_ADOParameter_,            create_ado_parameter)
TT_COM_CLASS(p4_ADORecord,                CLSID_ADORecord_,               create_ado_record)
TT_COM_CLASS(p4_ADORecordset,             CLSID_ADORecordset_,            create_ado_recordset)
TT_COM_CLASS(p4_ADOStream,                CLSID_ADOStream_,               create_ado_stream)
TT_COM_CLASS(p4_DataLinks,                CLSID_DataLinks_,               create_datalinks)
TT_COM_CLASS(p4_MSDAINITIALIZE,           CLSID_MSDAINITIALIZE_,          create_msdainit)
TT_COM_CLASS(p4_OLEDB_CONVERSIONLIBRARY,  CLSID_OLEDB_CONVERSIONLIB_,     create_oledb_conv)
TT_COM_CLASS(p4_OLEDB_EXTENDEDERRORINFO,  CLSID_OLEDB_EXTENDEDERRINFO_,   create_oledb_errinfo)
TT_COM_CLASS(p4_OLEDB_ROWPOSITIONLIBRARY, CLSID_OLEDB_ROWPOSITIONLIB_,    create_oledb_rowpos)
TT_COM_CLASS(p4_MSDASQL,                  CLSID_MSDASQL_,                 create_msdasql)
TT_COM_CLASS(p4_MSDASQLEnumerator,        CLSID_MSDASQLEnumerator_,       create_msdasql_enum)
TT_COM_CLASS(p4_DHTMLEdit,                CLSID_DHTMLEdit_,               create_dhtmledit)
TT_COM_CLASS(p4_DHTMLSafe,                CLSID_DHTMLSafe_,               create_dhtmlsafe)
TT_COM_CLASS(p4_CColorControlDmo,         CLSID_CColorControlDmo_,        create_color_ctrl_dmo)
TT_COM_CLASS(p4_CFrameRateConvertDmo,     CLSID_CFrameRateConvertDmo_,    create_fps_conv_dmo)
TT_COM_CLASS(p4_CWMAudioAEC,              CLSID_CWMAudioAEC_,             create_wma_aec_dmo)
TT_COM_CLASS(p4_TTSEngineCom,             CLSID_TTSEngineCom_,            create_tts_engine)
TT_COM_CLASS(p4_DsObjectPicker,           CLSID_DsObjectPicker_,          create_ds_picker)
TT_COM_CLASS(p4_RealTimeStylus,           CLSID_RealTimeStylus_,          create_rts)
TT_COM_CLASS(p4_UserIdentityManager,      CLSID_UserIdentityManager_,     create_uid_mgr)
TT_COM_CLASS(p4_DisplaySpecifier,         CLSID_DisplaySpecifier_,        create_disp_spec)
TT_COM_CLASS(p4_MMCVersionInfo,           CLSID_MMCVersionInfo_,          create_mmc_ver)
TT_COM_CLASS(p4_SpDataKey,                CLSID_SpDataKey_,               create_sp_datakey)
TT_COM_CLASS(p4_SpFileStream,             CLSID_SpFileStream_,            create_sp_filestream)
TT_COM_CLASS(p4_SpMMAudioEnum,            CLSID_SpMMAudioEnum_,           create_sp_mmaudio_enum)
TT_COM_CLASS(p4_SpMMAudioIn,              CLSID_SpMMAudioIn_,             create_sp_mmaudio_in)
TT_COM_CLASS(p4_SpMMAudioOut,             CLSID_SpMMAudioOut_,            create_sp_mmaudio_out)
TT_COM_CLASS(p4_SpObjectToken,            CLSID_SpObjectToken_,           create_sp_obj_token)
TT_COM_CLASS(p4_SpObjectTokenCategory,    CLSID_SpObjectTokenCategory_,   create_sp_obj_tokcat)
TT_COM_CLASS(p4_SpObjectTokenEnum,        CLSID_SpObjectTokenEnum_,       create_sp_obj_tokenum)
TT_COM_CLASS(p4_SpResourceManager,        CLSID_SpResourceManager_,       create_sp_res_mgr)
TT_COM_CLASS(p4_SpSharedRecognizer,       CLSID_SpSharedRecognizer_,      create_sp_shared_reco)
TT_COM_CLASS(p4_SpStream,                 CLSID_SpStream_,                create_sp_stream)
TT_COM_CLASS(p4_SpVoice,                  CLSID_SpVoice_,                 create_sp_voice)
TT_COM_CLASS(p4_D3DX8,                    CLSID_D3DX8_,                   create_d3dx8)
TT_COM_CLASS(p4_DirectX8,                 CLSID_DirectX8_,                create_directx8)

__attribute__((constructor))
static void register_p4_com_progids()
{
    tt_com_register_progid("DxDiag.DxDiagProvider",           &CLSID_DxDiagProvider_);
    tt_com_register_progid("DxDiag.DxDiagProvider.1",         &CLSID_DxDiagProvider_);
    tt_com_register_progid("gameux.GameExplorer",             &CLSID_GameExplorer_);
    tt_com_register_progid("gameux.GameExplorer.1",           &CLSID_GameExplorer_);
    tt_com_register_progid("gameux.GameStatistics",           &CLSID_GameStatistics_);
    tt_com_register_progid("gameux.GameStatistics.1",         &CLSID_GameStatistics_);
    tt_com_register_progid("Microsoft.Update.AutoUpdate",     &CLSID_AutomaticUpdates_);
    tt_com_register_progid("Microsoft.Update.AutoUpdate.1",   &CLSID_AutomaticUpdates_);
    tt_com_register_progid("Microsoft.Update.SystemInfo",     &CLSID_SystemInformation_);
    tt_com_register_progid("Microsoft.Update.SystemInfo.1",   &CLSID_SystemInformation_);
    tt_com_register_progid("Microsoft.Update.Installer",      &CLSID_UpdateInstaller_);
    tt_com_register_progid("Microsoft.Update.Installer.1",    &CLSID_UpdateInstaller_);
    tt_com_register_progid("Microsoft.Update.Session",        &CLSID_UpdateSession_);
    tt_com_register_progid("Microsoft.Update.Session.1",      &CLSID_UpdateSession_);
    tt_com_register_progid("Microsoft.Update.AgentInfo",      &CLSID_WindowsUpdateAgentInfo_);
    tt_com_register_progid("Microsoft.Update.AgentInfo.1",    &CLSID_WindowsUpdateAgentInfo_);
    tt_com_register_progid("Microsoft.Update.StringColl",     &CLSID_StringCollection_);
    tt_com_register_progid("Microsoft.Update.StringColl.1",   &CLSID_StringCollection_);
    tt_com_register_progid("ADODB.Command",                   &CLSID_ADOCommand_);
    tt_com_register_progid("ADODB.Command.6.0",               &CLSID_ADOCommand_);
    tt_com_register_progid("ADODB.Connection",                &CLSID_ADOConnection_);
    tt_com_register_progid("ADODB.Connection.6.0",            &CLSID_ADOConnection_);
    tt_com_register_progid("ADODB.Parameter",                 &CLSID_ADOParameter_);
    tt_com_register_progid("ADODB.Record",                    &CLSID_ADORecord_);
    tt_com_register_progid("ADODB.Recordset",                 &CLSID_ADORecordset_);
    tt_com_register_progid("ADODB.Recordset.6.0",             &CLSID_ADORecordset_);
    tt_com_register_progid("ADODB.Stream",                    &CLSID_ADOStream_);
    tt_com_register_progid("ADODB.Stream.6.0",                &CLSID_ADOStream_);
    tt_com_register_progid("DataLinks",                       &CLSID_DataLinks_);
    tt_com_register_progid("MSDASC.MSDAINITIALIZE",           &CLSID_MSDAINITIALIZE_);
    tt_com_register_progid("MSDASC.MSDAINITIALIZE.1",         &CLSID_MSDAINITIALIZE_);
    tt_com_register_progid("MSDADC",                          &CLSID_OLEDB_CONVERSIONLIB_);
    tt_com_register_progid("MSDADC.1",                        &CLSID_OLEDB_CONVERSIONLIB_);
    tt_com_register_progid("MSDAER",                          &CLSID_OLEDB_EXTENDEDERRINFO_);
    tt_com_register_progid("MSDAER.1",                        &CLSID_OLEDB_EXTENDEDERRINFO_);
    tt_com_register_progid("RowPosition.RowPosition",         &CLSID_OLEDB_ROWPOSITIONLIB_);
    tt_com_register_progid("RowPosition.RowPosition.1",       &CLSID_OLEDB_ROWPOSITIONLIB_);
    tt_com_register_progid("MSDASQL",                         &CLSID_MSDASQL_);
    tt_com_register_progid("MSDASQL.1",                       &CLSID_MSDASQL_);
    tt_com_register_progid("MSDASQLEnumerator",               &CLSID_MSDASQLEnumerator_);
    tt_com_register_progid("MSDASQLEnumerator.1",             &CLSID_MSDASQLEnumerator_);
    tt_com_register_progid("DHTMLEdit.DHTMLEdit",             &CLSID_DHTMLEdit_);
    tt_com_register_progid("DHTMLEdit.DHTMLEdit.1",           &CLSID_DHTMLEdit_);
    tt_com_register_progid("DHTMLSafe.DHTMLSafe",             &CLSID_DHTMLSafe_);
    tt_com_register_progid("DHTMLSafe.DHTMLSafe.1",           &CLSID_DHTMLSafe_);
    tt_com_register_progid("NODEMGR.MMCVersionInfo",          &CLSID_MMCVersionInfo_);
    tt_com_register_progid("NODEMGR.MMCVersionInfo.1",        &CLSID_MMCVersionInfo_);
    tt_com_register_progid("SAPI.SpDataKey",                  &CLSID_SpDataKey_);
    tt_com_register_progid("SAPI.SpDataKey.1",                &CLSID_SpDataKey_);
    tt_com_register_progid("SAPI.SpFileStream",               &CLSID_SpFileStream_);
    tt_com_register_progid("SAPI.SpFileStream.1",             &CLSID_SpFileStream_);
    tt_com_register_progid("SAPI.SpMMAudioOut",               &CLSID_SpMMAudioOut_);
    tt_com_register_progid("SAPI.SpMMAudioOut.1",             &CLSID_SpMMAudioOut_);
    tt_com_register_progid("SAPI.SpObjectToken",              &CLSID_SpObjectToken_);
    tt_com_register_progid("SAPI.SpObjectToken.1",            &CLSID_SpObjectToken_);
    tt_com_register_progid("SAPI.SpObjectTokenCategory",      &CLSID_SpObjectTokenCategory_);
    tt_com_register_progid("SAPI.SpObjectTokenCategory.1",    &CLSID_SpObjectTokenCategory_);
    tt_com_register_progid("SAPI.SpObjectTokenEnum",          &CLSID_SpObjectTokenEnum_);
    tt_com_register_progid("SAPI.SpObjectTokenEnum.1",        &CLSID_SpObjectTokenEnum_);
    tt_com_register_progid("SAPI.SpResourceManager",          &CLSID_SpResourceManager_);
    tt_com_register_progid("SAPI.SpResourceManager.1",        &CLSID_SpResourceManager_);
    tt_com_register_progid("SAPI.SpStream",                   &CLSID_SpStream_);
    tt_com_register_progid("SAPI.SpStream.1",                 &CLSID_SpStream_);
    tt_com_register_progid("SAPI.SpVoice",                    &CLSID_SpVoice_);
    tt_com_register_progid("SAPI.SpVoice.1",                  &CLSID_SpVoice_);
    tt_com_register_progid("DIRECT.D3DX8.0",                  &CLSID_D3DX8_);
    tt_com_register_progid("DIRECT.DirectX8.0",               &CLSID_DirectX8_);
}

/* ================================================================== 17. Per-DLL Filtered Exports */

static HRESULT dll_get_class_object_checked(const GUID *const *allowed, size_t n,
                                            const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !tt_mem_readable(clsid, sizeof(GUID)) || !iid || !tt_mem_readable(iid, sizeof(GUID)))
        return E_INVALIDARG;
    for (size_t i = 0; i < n; i++) {
        if (*clsid == *allowed[i]) return tt_com_builtin_class_object(*clsid, *iid, out);
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_p4com_DllCanUnloadNow(void)     { return S_FALSE; }
static WINAPI HRESULT tt_p4com_DllRegisterServer(void)   { return S_OK; }
static WINAPI HRESULT tt_p4com_DllUnregisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_dxdiagn_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_DxDiagProvider_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_gameux_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_GameExplorer_, &CLSID_GameStatistics_ };
    return dll_get_class_object_checked(kList, 2, c, i, o);
}

static WINAPI HRESULT tt_wuapi_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = {
        &CLSID_AutomaticUpdates_, &CLSID_SystemInformation_, &CLSID_UpdateInstaller_,
        &CLSID_UpdateSession_, &CLSID_WindowsUpdateAgentInfo_, &CLSID_StringCollection_,
    };
    return dll_get_class_object_checked(kList, 6, c, i, o);
}

static WINAPI HRESULT tt_msado15_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = {
        &CLSID_ADOCommand_, &CLSID_ADOConnection_, &CLSID_ADOParameter_,
        &CLSID_ADORecord_, &CLSID_ADORecordset_, &CLSID_ADOStream_,
    };
    return dll_get_class_object_checked(kList, 6, c, i, o);
}

static WINAPI HRESULT tt_oledb32_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = {
        &CLSID_DataLinks_, &CLSID_MSDAINITIALIZE_, &CLSID_OLEDB_CONVERSIONLIB_,
        &CLSID_OLEDB_EXTENDEDERRINFO_, &CLSID_OLEDB_ROWPOSITIONLIB_,
    };
    return dll_get_class_object_checked(kList, 5, c, i, o);
}

static WINAPI HRESULT tt_msdasql_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_MSDASQL_, &CLSID_MSDASQLEnumerator_ };
    return dll_get_class_object_checked(kList, 2, c, i, o);
}

static WINAPI HRESULT tt_dhtmled_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_DHTMLEdit_, &CLSID_DHTMLSafe_ };
    return dll_get_class_object_checked(kList, 2, c, i, o);
}

static WINAPI HRESULT tt_msvdsp_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_CColorControlDmo_, &CLSID_CFrameRateConvertDmo_ };
    return dll_get_class_object_checked(kList, 2, c, i, o);
}

static WINAPI HRESULT tt_mfwmaaec_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_CWMAudioAEC_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_msttsengine_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_TTSEngineCom_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_objsel_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_DsObjectPicker_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_rtscom_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_RealTimeStylus_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_msident_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_UserIdentityManager_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_dsuiext_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_DisplaySpecifier_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

struct DSBROWSEINFOW_ {
    DWORD        cbStruct;
    HWND         hwndOwner;
    const WCHAR *pszCaption;
    const WCHAR *pszTitle;
    const WCHAR *pszRoot;
    WCHAR       *pszPath;
    ULONG        cchPath;
    DWORD        dwFlags;
    void        *pfnCallback;
    LPARAM       lParam;
    DWORD        dwReturnFormat;
    const WCHAR *pUserName;
    const WCHAR *pPassword;
    WCHAR       *pszObjectClass;
    ULONG        cchObjectClass;
};

struct DSBROWSEINFOA_ {
    DWORD        cbStruct;
    HWND         hwndOwner;
    const char  *pszCaption;
    const char  *pszTitle;
    const WCHAR *pszRoot;
    WCHAR       *pszPath;
    ULONG        cchPath;
    DWORD        dwFlags;
    void        *pfnCallback;
    LPARAM       lParam;
    DWORD        dwReturnFormat;
    const WCHAR *pUserName;
    const WCHAR *pPassword;
    WCHAR       *pszObjectClass;
    ULONG        cchObjectClass;
};
static_assert(sizeof(DSBROWSEINFOW_) == (TT_64 ? 112u : 60u), "DSBROWSEINFOW layout mismatch");
static_assert(sizeof(DSBROWSEINFOA_) == sizeof(DSBROWSEINFOW_), "DSBROWSEINFOA layout mismatch");

static WINAPI int tt_DsBrowseForContainerW(DSBROWSEINFOW_ *pInfo)
{
    if (!pInfo || !tt_mem_readable(pInfo, sizeof(DWORD))) return -1;
    DWORD cb = 0;
    memcpy(&cb, pInfo, sizeof(cb));
    if (cb != sizeof(DSBROWSEINFOW_) || !tt_mem_readable(pInfo, sizeof(DSBROWSEINFOW_))) return -1;
    DSBROWSEINFOW_ info = {};
    memcpy(&info, pInfo, sizeof(info));
    size_t path_bytes = 0;
    if (!info.pszPath || info.cchPath == 0 ||
        !tt::checked_mul((size_t)info.cchPath, sizeof(WCHAR), &path_bytes) ||
        !tt_mem_writable(info.pszPath, path_bytes))
        return -1;
    std::u16string tmp;
    if (!safe_read_wstr(info.pszCaption, &tmp, true) || !safe_read_wstr(info.pszTitle, &tmp, true) ||
        !safe_read_wstr(info.pszRoot, &tmp, true) || !safe_read_wstr(info.pUserName, &tmp, true) ||
        !safe_read_wstr(info.pPassword, &tmp, true))
        return -1;
    if ((info.dwFlags & 0x01000000u /* DSBI_RETURNOBJECTCLASS */) != 0 && info.cchObjectClass > 0) {
        size_t cls_bytes = 0;
        if (!info.pszObjectClass || !tt::checked_mul((size_t)info.cchObjectClass, sizeof(WCHAR), &cls_bytes) ||
            !tt_mem_writable(info.pszObjectClass, cls_bytes))
            return -1;
    }
    return 2 /* IDCANCEL */;
}

static WINAPI int tt_DsBrowseForContainerA(DSBROWSEINFOA_ *pInfo)
{
    if (!pInfo || !tt_mem_readable(pInfo, sizeof(DWORD))) return -1;
    DWORD cb = 0;
    memcpy(&cb, pInfo, sizeof(cb));
    if (cb != sizeof(DSBROWSEINFOA_) || !tt_mem_readable(pInfo, sizeof(DSBROWSEINFOA_))) return -1;
    DSBROWSEINFOA_ info = {};
    memcpy(&info, pInfo, sizeof(info));
    size_t path_bytes = 0;
    if (!info.pszPath || info.cchPath == 0 ||
        !tt::checked_mul((size_t)info.cchPath, sizeof(WCHAR), &path_bytes) ||
        !tt_mem_writable(info.pszPath, path_bytes))
        return -1;
    std::string atmp;
    std::u16string wtmp;
    if (!tt_read_guest_astr(info.pszCaption, atmp, kMaxGuestStr, true) ||
        !tt_read_guest_astr(info.pszTitle, atmp, kMaxGuestStr, true) ||
        !safe_read_wstr(info.pszRoot, &wtmp, true) || !safe_read_wstr(info.pUserName, &wtmp, true) ||
        !safe_read_wstr(info.pPassword, &wtmp, true))
        return -1;
    if ((info.dwFlags & 0x01000000u /* DSBI_RETURNOBJECTCLASS */) != 0 && info.cchObjectClass > 0) {
        size_t cls_bytes = 0;
        if (!info.pszObjectClass || !tt::checked_mul((size_t)info.cchObjectClass, sizeof(WCHAR), &cls_bytes) ||
            !tt_mem_writable(info.pszObjectClass, cls_bytes))
            return -1;
    }
    return 2 /* IDCANCEL */;
}

static WINAPI HRESULT tt_DsGetFriendlyClassName(WCHAR *pszObjectClass, WCHAR *pszBuffer, UINT cchBuffer)
{
    std::u16string cls;
    if (!safe_read_wstr(pszObjectClass, &cls, false) || cls.empty() || !pszBuffer || cchBuffer == 0)
        return E_INVALIDARG;
    return write_wstr_buf(dsuiext_friendly_class_name(cls), pszBuffer, cchBuffer, DXDIAG_E_INSUFFICIENT_BUF_);
}

static WINAPI HANDLE tt_DsGetIcon(DWORD dwFlags, WCHAR *pszObjectClass, INT cxImage, INT cyImage)
{
    std::u16string cls;
    if (!safe_read_wstr(pszObjectClass, &cls, false) || cls.empty() || cxImage < 0 || cyImage < 0)
        return nullptr;
    return dsuiext_load_icon(cls, dwFlags, cxImage, cyImage);
}

static WINAPI HRESULT tt_mmcndmgr_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_MMCVersionInfo_ };
    return dll_get_class_object_checked(kList, 1, c, i, o);
}

static WINAPI HRESULT tt_sapi_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = {
        &CLSID_SpDataKey_, &CLSID_SpFileStream_, &CLSID_SpMMAudioEnum_, &CLSID_SpMMAudioIn_,
        &CLSID_SpMMAudioOut_, &CLSID_SpObjectToken_, &CLSID_SpObjectTokenCategory_, &CLSID_SpObjectTokenEnum_,
        &CLSID_SpResourceManager_, &CLSID_SpSharedRecognizer_, &CLSID_SpStream_, &CLSID_SpVoice_,
    };
    return dll_get_class_object_checked(kList, 12, c, i, o);
}

static WINAPI HRESULT tt_dx8vb_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_D3DX8_, &CLSID_DirectX8_ };
    return dll_get_class_object_checked(kList, 2, c, i, o);
}

} // namespace tt_p4_com

TT_EXPORTS("dxdiagn", dxdiagn_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_dxdiagn_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("gameux", gameux_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_gameux_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("wuapi", wuapi_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_wuapi_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("msado15", msado15_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_msado15_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("oledb32", oledb32_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_oledb32_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("msdasql", msdasql_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_msdasql_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("dhtmled.ocx", dhtmled_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_dhtmled_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("msvdsp", msvdsp_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_msvdsp_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("mfwmaaec", mfwmaaec_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_mfwmaaec_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("msttsengine", msttsengine_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_msttsengine_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("objsel", objsel_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_objsel_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("rtscom", rtscom_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_rtscom_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("msident", msident_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_msident_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("dsuiext", dsuiext_com490,
    { "DllCanUnloadNow",        (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",      (void *)tt_p4_com::tt_dsuiext_DllGetClassObject },
    { "DllRegisterServer",      (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer",    (void *)tt_p4_com::tt_p4com_DllUnregisterServer },
    { "DsBrowseForContainerA",  (void *)tt_p4_com::tt_DsBrowseForContainerA },
    { "DsBrowseForContainerW",  (void *)tt_p4_com::tt_DsBrowseForContainerW },
    { "DsGetFriendlyClassName", (void *)tt_p4_com::tt_DsGetFriendlyClassName },
    { "DsGetIcon",              (void *)tt_p4_com::tt_DsGetIcon })

TT_EXPORTS("mmcndmgr", mmcndmgr_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_mmcndmgr_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("sapi", sapi_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_sapi_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })

TT_EXPORTS("dx8vb", dx8vb_com490,
    { "DllCanUnloadNow",     (void *)tt_p4_com::tt_p4com_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_p4_com::tt_dx8vb_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p4_com::tt_p4com_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p4_com::tt_p4com_DllUnregisterServer })
