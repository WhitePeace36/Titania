/*
 * WinRT Runtime Classes 100% Closure test (Topic 488):
 *   - Verifies RoGetActivationFactory for ALL 57 WinRT runtime classes (50 p2-2-launcher-web,
 *     3 p3-3-com/wintypes, 4 p4-other) + canonical IUnknown identity + IAgileObject + GetRuntimeClassName.
 *   - Verifies all 32 WinRT DLLs expose per-DLL filtered DllGetActivationFactory + DllCanUnloadNow
 *     (accepting own classes and rejecting foreign classes with CLASS_E_CLASSNOTAVAILABLE).
 *   - Deep behavioral verification for ApiInformation, PropertyValue, DataWriter (ByteOrder/UnicodeEncoding/DetachBuffer),
 *     CryptographicBuffer (Random/Hex/Base64/UTF-8/UTF-16LE/UTF-16BE/Compare/CopyToByteArray),
 *     Language, GeographicRegion, ApplicationLanguages, GlobalizationPreferences,
 *     DisplayInformation, AdvancedColorInfo, DesignMode, Package, ThreadPool::RunAsync,
 *     ToastNotification & ToastNotificationManager, ColorHelper, JsonValue/JsonObject/JsonArray,
 *     UISettings, AccessibilitySettings, UIViewSettings, InputPane, CoreDragDropManager,
 *     IsolatedWindowsEnvironmentHost, DeviceAccessInformation, DeviceInformation, Radio,
 *     BluetoothAdapter/BluetoothLEAdvertisementWatcher, UsbDevice, Geolocator, GraphicsCaptureSession,
 *     PackageManager, AppCapability, MediaPlayer, SystemMediaTransportControls,
 *     SpeechRecognizer, SystemIdentification, SmbiosInformation, ApplicationData.
 *   - NULL and invalid pointer edge-case hardening under TITANIA_STRICT=1.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct HSTRING__ *HSTRING;
typedef struct { int64_t value; } EventRegistrationToken;
typedef struct { float X; float Y; } WinRtPoint;
typedef struct { float Width; float Height; } WinRtSize;
typedef struct { float X; float Y; float Width; float Height; } WinRtRect;
typedef struct { int64_t UniversalTime; } WinRtDateTime;
typedef struct { int64_t Duration; } WinRtTimeSpan;
typedef struct { uint8_t A; uint8_t R; uint8_t G; uint8_t B; } WinRtColor;

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* combase WinRT entry points */
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, uint32_t, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING, uint32_t *);
typedef HRESULT (WINAPI *pfn_DllGetActivationFactory)(HSTRING, void **);
typedef HRESULT (WINAPI *pfn_DllCanUnloadNow)(void);

static pfn_RoInitialize              fn_RoInitialize;
static pfn_RoUninitialize            fn_RoUninitialize;
static pfn_RoGetActivationFactory    fn_RoGetActivationFactory;
static pfn_RoActivateInstance        fn_RoActivateInstance;
static pfn_WindowsCreateString       fn_WindowsCreateString;
static pfn_WindowsDeleteString       fn_WindowsDeleteString;
static pfn_WindowsGetStringRawBuffer fn_WindowsGetStringRawBuffer;

static HSTRING make_hstr(const WCHAR *s)
{
    HSTRING h = NULL;
    uint32_t len = (uint32_t)wcslen(s);
    HRESULT hr = fn_WindowsCreateString(s, len, &h);
    CHECK(hr == S_OK, "WindowsCreateString failed hr=0x%08lx", (unsigned long)hr);
    return h;
}

static int hstr_eq(HSTRING h, const WCHAR *expected)
{
    uint32_t len = 0;
    const WCHAR *buf = fn_WindowsGetStringRawBuffer(h, &len);
    if (!expected[0]) return len == 0;
    return buf && len == (uint32_t)wcslen(expected) && wmemcmp(buf, expected, len) == 0;
}

/* Core GUIDs */
static const GUID kIID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IInspectable        = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory  = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAgileObject        = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID kIID_IClosable           = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };
static const GUID kIID_IBuffer             = { 0x905A0FE0, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kIID_IBufferByteAccess   = { 0x905A0FEF, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kIID_IAsyncInfo          = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAsyncAction        = { 0x5A648006, 0x843A, 0x4DA9, { 0x86,0x5B,0x9D,0x26,0xE5,0xDF,0xAD,0x7B } };
static const GUID kIID_IWorkItemHandler    = { 0x1D1A8B8B, 0xFA66, 0x414F, { 0x9C,0xBD,0xB6,0x5F,0xC9,0x9D,0x17,0xFA } };
static const GUID kIID_IApiInfoStatics     = { 0x997439FE, 0xF681, 0x4A11, { 0xB4,0x16,0xC1,0x3A,0x47,0xE8,0xBA,0x36 } };
static const GUID kIID_IDataWriter         = { 0x64B89265, 0xD341, 0x4922, { 0xB3,0x8A,0xDD,0x4A,0xF8,0x80,0x8C,0x4E } };
static const GUID kIID_IPropValStatics     = { 0x629BDBC8, 0xD932, 0x4FF4, { 0x96,0xB9,0x8D,0x96,0xC5,0xC1,0xE8,0x58 } };
static const GUID kIID_IPropVal            = { 0x4BD682DD, 0x7554, 0x40E9, { 0x9A,0x9B,0x82,0x65,0x4E,0xDE,0x7E,0x62 } };
static const GUID kIID_ICryptoBufStatics   = { 0x320B7E22, 0x3CB0, 0x4CDF, { 0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB } };
static const GUID kIID_ILangFactory        = { 0x9B0252AC, 0x0C27, 0x44F8, { 0xB7,0x92,0x97,0x93,0xFB,0x66,0xC6,0x3E } };
static const GUID kIID_ILangStatics        = { 0xB23CD557, 0x0865, 0x46D4, { 0x89,0xB8,0xD5,0x9B,0xE8,0x99,0x0F,0x0D } };
static const GUID kIID_IGeoReg             = { 0x01E9A621, 0x4A64, 0x4ED9, { 0x95,0x4F,0x9E,0xDE,0xB0,0x7B,0xD9,0x03 } };
static const GUID kIID_IGeoRegFactory      = { 0x53425270, 0x77B4, 0x426B, { 0x85,0x9F,0x81,0xE1,0x9D,0x51,0x25,0x46 } };
static const GUID kIID_IAppLangStatics     = { 0x75B40847, 0x0A4C, 0x4A92, { 0x95,0x65,0xFD,0x63,0xC9,0x5F,0x7A,0xED } };
static const GUID kIID_IGlobPrefsStatics   = { 0x01BF4326, 0xED37, 0x4E96, { 0xB0,0xE9,0xC1,0x34,0x0D,0x1E,0xA1,0x58 } };
static const GUID kIID_IDispInfoStatics    = { 0xC6A02A6C, 0xD452, 0x44DC, { 0xBA,0x07,0x96,0xF3,0xC6,0xAD,0xF9,0xD1 } };
static const GUID kIID_IDispInfo2          = { 0x4DCD0021, 0xFAD1, 0x4B8E, { 0x8E,0xDF,0x77,0x58,0x87,0xB8,0xBF,0x19 } };
static const GUID kIID_IDispInfo4          = { 0xC972CE2F, 0x1242, 0x46BE, { 0xB5,0x36,0xE1,0xAA,0xFE,0x9E,0x7A,0xCF } };
static const GUID kIID_IDispInfo5          = { 0x3A5442DC, 0x2CDE, 0x4A8D, { 0x80,0xD1,0x21,0xDC,0x5A,0xDC,0xC1,0xAA } };
static const GUID kIID_IDesignModeStatics  = { 0x2C3893CC, 0xF81A, 0x4E7A, { 0xB8,0x57,0x76,0xA8,0x08,0x87,0xE1,0x85 } };
static const GUID kIID_IPackageStatics     = { 0x4E534BDF, 0x2960, 0x4878, { 0x97,0xA4,0x96,0x24,0xDE,0xB7,0x2F,0x2D } };
static const GUID kIID_IThreadPoolStatics  = { 0xB6BF67DD, 0x84BD, 0x44F8, { 0xAC,0x1C,0x93,0xEB,0xCB,0x9D,0xBA,0x91 } };
static const GUID kIID_IToastFactory       = { 0x04124B20, 0x82C6, 0x4229, { 0xB1,0x09,0xFD,0x9E,0xD4,0x66,0x2B,0x53 } };
static const GUID kIID_IToastMgrStatics    = { 0x50AC103F, 0xD235, 0x4598, { 0xBB,0xEF,0x98,0xFE,0x4D,0x1A,0x3A,0xD4 } };
static const GUID kIID_IColorHelperStatics = { 0x8504DBEA, 0xFB6A, 0x4144, { 0xA6,0xC2,0x33,0x49,0x9C,0x92,0x84,0xF5 } };
static const GUID kIID_IJsonValueStatics   = { 0x5F6B544A, 0x2F53, 0x48E1, { 0x91,0xA3,0xF7,0x8B,0x50,0xA6,0x34,0x5C } };
static const GUID kIID_IJsonObject         = { 0x064E24DD, 0x29C2, 0x4F83, { 0x9A,0xC1,0x9E,0xE1,0x15,0x78,0xBE,0xB3 } };
static const GUID kIID_IRadioStatics       = { 0x5FB6A12E, 0x67CB, 0x46AE, { 0xAA,0xE9,0x65,0x91,0x9F,0x86,0xEF,0xF4 } };
static const GUID kIID_IDevInfoStatics     = { 0xC17F100E, 0x3A46, 0x4A78, { 0x80,0x13,0x76,0x9D,0xC9,0xB9,0x73,0x90 } };
static const GUID kIID_IMediaPlayer        = { 0x381A83CB, 0x6FFF, 0x499B, { 0x8D,0x64,0x28,0x85,0xDF,0xC1,0x24,0x9E } };
static const GUID kIID_ISysIdStatics       = { 0x5581F42A, 0xD3DF, 0x4D93, { 0xA3,0x7D,0xC4,0x1A,0x61,0x6C,0x6D,0x01 } };
static const GUID kIID_ISmbiosStatics      = { 0x080CCA7C, 0x637C, 0x48C4, { 0xB7,0x28,0xF9,0x27,0x38,0x12,0xDB,0x8E } };
static const GUID kIID_IIsoHostStatics     = { 0x2C0E22C7, 0x05A0, 0x517A, { 0xB8,0x1C,0x6E,0xE8,0x79,0x0C,0x38,0x1F } };
static const GUID kIID_IVectorView_HSTRING = { 0x2F13C006, 0xA03A, 0x5F69, { 0xB0,0x90,0x75,0xA4,0x3E,0x33,0x42,0x3E } };
static const GUID kIID_IVector_HSTRING     = { 0x98B9ACC1, 0x4B56, 0x532E, { 0xAC,0x73,0x03,0xD5,0x29,0x1C,0xCA,0x90 } };
static const GUID kIID_IIterable_HSTRING   = { 0xE2FCC7C1, 0x3BFC, 0x5A0B, { 0xB2,0xB0,0x72,0xE7,0x69,0xD1,0xCB,0x7E } };
static const GUID kIID_IXmlDocument        = { 0xF7F3A506, 0x1E87, 0x42D6, { 0xBC,0xFB,0xB8,0xC8,0x09,0xFA,0x54,0x94 } };
static const GUID kIID_ISpeechRecListFact  = { 0x40F3CDC7, 0x562A, 0x426A, { 0x9F,0x3B,0x3B,0x4E,0x28,0x2B,0xE1,0xD5 } };
static const GUID kIID_ISpeechRecList      = { 0x09C487E9, 0xE4AD, 0x4526, { 0x81,0xF2,0x49,0x46,0xFB,0x48,0x1D,0x98 } };
static const GUID kIID_IGeolocator         = { 0xA9C3BF62, 0x4524, 0x4989, { 0x8A,0xA9,0xDE,0x01,0x9D,0x2E,0x55,0x1F } };
static const GUID kIID_IUserConsentStatics = { 0xAF4F3F91, 0x564C, 0x4DDC, { 0xB8,0xB5,0x97,0x34,0x47,0x62,0x7C,0x65 } };
static const GUID kIID_ICoreInputViewStat  = { 0x7D9B97CD, 0xEDBE, 0x49CF, { 0xA5,0x4F,0x33,0x7D,0xE0,0x52,0x90,0x7F } };
static const GUID kIID_IPackageManager     = { 0x9A7D4B65, 0x5E8F, 0x4FC7, { 0xA2,0xE5,0x7F,0x69,0x25,0xCB,0x8B,0x53 } };
static const GUID kIID_IJsonValue          = { 0xA3219ECB, 0xF0B3, 0x4DCD, { 0xBE,0xEE,0x19,0xD4,0x8C,0xD3,0xED,0x1E } };
static const GUID kIID_IIterable_CoreOccl  = { 0x0A11958B, 0x63DA, 0x5566, { 0x91,0x3A,0x18,0x05,0x50,0xDA,0xD2,0x6A } };
static const GUID kIID_IIterable_Package   = { 0x69AD6AA7, 0x0C49, 0x5F27, { 0xA5,0xEB,0xEF,0x4D,0x59,0x46,0x7B,0x6D } };
static const GUID kIID_IIterable_Radio     = { 0xE82500AF, 0x1F53, 0x504E, { 0xB8,0xBE,0xDA,0xC4,0xFB,0xB6,0x90,0x84 } };
static const GUID kIID_IIterable_IsoHost   = { 0xE2C0CC79, 0x8015, 0x5196, { 0x8B,0x32,0x7A,0x08,0x87,0xA0,0x91,0xBD } };
static const GUID kIID_Invalid             = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x12,0x34,0x56,0x78 } };

/* Minimal C COM vtables matching exact WinRT ABI */
typedef struct IInspVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl;
typedef struct { IInspVtbl *v; } IInsp;

typedef struct IActFactVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActFactVtbl;
typedef struct { IActFactVtbl *v; } IActFact;

typedef struct IBufVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Capacity)(void *, uint32_t *);
    HRESULT (WINAPI *get_Length)(void *, uint32_t *);
    HRESULT (WINAPI *put_Length)(void *, uint32_t);
} IBufVtbl;
typedef struct { IBufVtbl *v; } IBuf;

typedef struct IBufBAVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Buffer)(void *, uint8_t **);
} IBufBAVtbl;
typedef struct { IBufBAVtbl *v; } IBufBA;

typedef struct IAsyncInfoVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Id)(void *, uint32_t *);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Close)(void *);
} IAsyncInfoVtbl;
typedef struct { IAsyncInfoVtbl *v; } IAsyncInfoC;

typedef struct IAsyncActionVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *);
} IAsyncActionVtbl;
typedef struct { IAsyncActionVtbl *v; } IAsyncActionC;

typedef struct IAsyncOpI32Vtbl {
    IInspVtbl base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, int32_t *);
} IAsyncOpI32Vtbl;
typedef struct { IAsyncOpI32Vtbl *v; } IAsyncOpI32;

typedef struct IAsyncOpPtrVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpPtrVtbl;
typedef struct { IAsyncOpPtrVtbl *v; } IAsyncOpPtr;

typedef struct IVecViewStrVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, HSTRING *);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, HSTRING, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, HSTRING *, uint32_t *);
} IVecViewStrVtbl;
typedef struct { IVecViewStrVtbl *v; } IVecViewStr;

typedef struct IApiInfoVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *IsTypePresent)(void *, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsMethodPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsMethodPresentWithArity)(void *, HSTRING, HSTRING, uint32_t, uint8_t *);
    HRESULT (WINAPI *IsEventPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsPropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsReadOnlyPropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsWriteablePropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsEnumNamedValuePresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsApiContractPresentByMajor)(void *, HSTRING, uint16_t, uint8_t *);
    HRESULT (WINAPI *IsApiContractPresentByMajorAndMinor)(void *, HSTRING, uint16_t, uint16_t, uint8_t *);
} IApiInfoVtbl;
typedef struct { IApiInfoVtbl *v; } IApiInfo;

typedef struct IDataWriterVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_UnstoredBufferLength)(void *, uint32_t *);
    HRESULT (WINAPI *get_UnicodeEncoding)(void *, int32_t *);
    HRESULT (WINAPI *put_UnicodeEncoding)(void *, int32_t);
    HRESULT (WINAPI *get_ByteOrder)(void *, int32_t *);
    HRESULT (WINAPI *put_ByteOrder)(void *, int32_t);
    HRESULT (WINAPI *WriteByte)(void *, uint8_t);
    HRESULT (WINAPI *WriteBytes)(void *, uint32_t, const uint8_t *);
    HRESULT (WINAPI *WriteBuffer)(void *, void *);
    HRESULT (WINAPI *WriteBufferRange)(void *, void *, uint32_t, uint32_t);
    HRESULT (WINAPI *WriteBoolean)(void *, uint8_t);
    HRESULT (WINAPI *WriteGuid)(void *, GUID);
    HRESULT (WINAPI *WriteInt16)(void *, int16_t);
    HRESULT (WINAPI *WriteInt32)(void *, int32_t);
    HRESULT (WINAPI *WriteInt64)(void *, int64_t);
    HRESULT (WINAPI *WriteUInt16)(void *, uint16_t);
    HRESULT (WINAPI *WriteUInt32)(void *, uint32_t);
    HRESULT (WINAPI *WriteUInt64)(void *, uint64_t);
    HRESULT (WINAPI *WriteSingle)(void *, float);
    HRESULT (WINAPI *WriteDouble)(void *, double);
    HRESULT (WINAPI *WriteDateTime)(void *, WinRtDateTime);
    HRESULT (WINAPI *WriteTimeSpan)(void *, WinRtTimeSpan);
    HRESULT (WINAPI *WriteString)(void *, HSTRING, uint32_t *);
    HRESULT (WINAPI *MeasureString)(void *, HSTRING, uint32_t *);
    HRESULT (WINAPI *StoreAsync)(void *, void **);
    HRESULT (WINAPI *FlushAsync)(void *, void **);
    HRESULT (WINAPI *DetachBuffer)(void *, IBuf **);
    HRESULT (WINAPI *DetachStream)(void *, void **);
} IDataWriterVtbl;
typedef struct { IDataWriterVtbl *v; } IDataWriterC;

typedef struct ICryptoBufVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Compare)(void *, IBuf *, IBuf *, uint8_t *);
    HRESULT (WINAPI *GenerateRandom)(void *, uint32_t, IBuf **);
    HRESULT (WINAPI *GenerateRandomNumber)(void *, uint32_t *);
    HRESULT (WINAPI *CreateFromByteArray)(void *, uint32_t, const uint8_t *, IBuf **);
    HRESULT (WINAPI *CopyToByteArray)(void *, IBuf *, uint32_t *, uint8_t **);
    HRESULT (WINAPI *DecodeFromHexString)(void *, HSTRING, IBuf **);
    HRESULT (WINAPI *EncodeToHexString)(void *, IBuf *, HSTRING *);
    HRESULT (WINAPI *DecodeFromBase64String)(void *, HSTRING, IBuf **);
    HRESULT (WINAPI *EncodeToBase64String)(void *, IBuf *, HSTRING *);
    HRESULT (WINAPI *ConvertStringToBinary)(void *, HSTRING, int32_t, IBuf **);
    HRESULT (WINAPI *ConvertBinaryToString)(void *, int32_t, IBuf *, HSTRING *);
} ICryptoBufVtbl;
typedef struct { ICryptoBufVtbl *v; } ICryptoBuf;

typedef struct IPropValStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateEmpty)(void *, void **);
    HRESULT (WINAPI *CreateUInt8)(void *, uint8_t, void **);
    HRESULT (WINAPI *CreateInt16)(void *, int16_t, void **);
    HRESULT (WINAPI *CreateUInt16)(void *, uint16_t, void **);
    HRESULT (WINAPI *CreateInt32)(void *, int32_t, void **);
    HRESULT (WINAPI *CreateUInt32)(void *, uint32_t, void **);
    HRESULT (WINAPI *CreateInt64)(void *, int64_t, void **);
    HRESULT (WINAPI *CreateUInt64)(void *, uint64_t, void **);
    HRESULT (WINAPI *CreateSingle)(void *, float, void **);
    HRESULT (WINAPI *CreateDouble)(void *, double, void **);
    HRESULT (WINAPI *CreateChar16)(void *, WCHAR, void **);
    HRESULT (WINAPI *CreateBoolean)(void *, uint8_t, void **);
    HRESULT (WINAPI *CreateString)(void *, HSTRING, void **);
} IPropValStaticsVtbl;
typedef struct { IPropValStaticsVtbl *v; } IPropValStatics;

typedef struct IPropValVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Type)(void *, int32_t *);
    HRESULT (WINAPI *get_IsNumericScalar)(void *, uint8_t *);
    HRESULT (WINAPI *GetUInt8)(void *, uint8_t *);
    HRESULT (WINAPI *GetInt16)(void *, int16_t *);
    HRESULT (WINAPI *GetUInt16)(void *, uint16_t *);
    HRESULT (WINAPI *GetInt32)(void *, int32_t *);
    HRESULT (WINAPI *GetUInt32)(void *, uint32_t *);
    HRESULT (WINAPI *GetInt64)(void *, int64_t *);
    HRESULT (WINAPI *GetUInt64)(void *, uint64_t *);
    HRESULT (WINAPI *GetSingle)(void *, float *);
    HRESULT (WINAPI *GetDouble)(void *, double *);
    HRESULT (WINAPI *GetChar16)(void *, WCHAR *);
    HRESULT (WINAPI *GetBoolean)(void *, uint8_t *);
    HRESULT (WINAPI *GetString)(void *, HSTRING *);
} IPropValVtbl;
typedef struct { IPropValVtbl *v; } IPropVal;

typedef struct ILangVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_LanguageTag)(void *, HSTRING *);
    HRESULT (WINAPI *get_DisplayName)(void *, HSTRING *);
    HRESULT (WINAPI *get_NativeName)(void *, HSTRING *);
    HRESULT (WINAPI *get_Script)(void *, HSTRING *);
} ILangVtbl;
typedef struct { ILangVtbl *v; } ILang;

typedef struct ILangFactoryVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateLanguage)(void *, HSTRING, ILang **);
} ILangFactoryVtbl;
typedef struct { ILangFactoryVtbl *v; } ILangFactory;

typedef struct ILangStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *IsWellFormed)(void *, HSTRING, uint8_t *);
    HRESULT (WINAPI *get_CurrentInputMethodLanguageTag)(void *, HSTRING *);
} ILangStaticsVtbl;
typedef struct { ILangStaticsVtbl *v; } ILangStatics;

typedef struct IGeoRegVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Code)(void *, HSTRING *);
    HRESULT (WINAPI *get_CodeTwoLetter)(void *, HSTRING *);
    HRESULT (WINAPI *get_CodeThreeLetter)(void *, HSTRING *);
    HRESULT (WINAPI *get_CodeThreeDigit)(void *, HSTRING *);
    HRESULT (WINAPI *get_DisplayName)(void *, HSTRING *);
    HRESULT (WINAPI *get_NativeName)(void *, HSTRING *);
    HRESULT (WINAPI *get_CurrenciesInUse)(void *, IVecViewStr **);
} IGeoRegVtbl;
typedef struct { IGeoRegVtbl *v; } IGeoReg;

typedef struct IGeoRegFactoryVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateGeographicRegion)(void *, HSTRING, IGeoReg **);
} IGeoRegFactoryVtbl;
typedef struct { IGeoRegFactoryVtbl *v; } IGeoRegFactory;

typedef struct IDispInfoStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetForCurrentView)(void *, void **);
} IDispInfoStaticsVtbl;
typedef struct { IDispInfoStaticsVtbl *v; } IDispInfoStatics;

typedef struct IDispInfoVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_CurrentOrientation)(void *, int32_t *);
    HRESULT (WINAPI *get_NativeOrientation)(void *, int32_t *);
    HRESULT (WINAPI *add_OrientationChanged)(void *, void *, EventRegistrationToken *);
    HRESULT (WINAPI *remove_OrientationChanged)(void *, EventRegistrationToken);
    HRESULT (WINAPI *get_ResolutionScale)(void *, int32_t *);
    HRESULT (WINAPI *get_LogicalDpi)(void *, float *);
    HRESULT (WINAPI *get_RawDpiX)(void *, float *);
    HRESULT (WINAPI *get_RawDpiY)(void *, float *);
} IDispInfoVtbl;
typedef struct { IDispInfoVtbl *v; } IDispInfo;

typedef struct IDispInfo4Vtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_ScreenWidthInRawPixels)(void *, uint32_t *);
    HRESULT (WINAPI *get_ScreenHeightInRawPixels)(void *, uint32_t *);
} IDispInfo4Vtbl;
typedef struct { IDispInfo4Vtbl *v; } IDispInfo4;

typedef struct IDispInfo5Vtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetAdvancedColorInfo)(void *, void **);
} IDispInfo5Vtbl;
typedef struct { IDispInfo5Vtbl *v; } IDispInfo5;

typedef struct IAdvColorVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_CurrentAdvancedColorKind)(void *, int32_t *);
    HRESULT (WINAPI *get_RedPrimary)(void *, WinRtPoint *);
    HRESULT (WINAPI *get_GreenPrimary)(void *, WinRtPoint *);
    HRESULT (WINAPI *get_BluePrimary)(void *, WinRtPoint *);
    HRESULT (WINAPI *get_WhitePoint)(void *, WinRtPoint *);
    HRESULT (WINAPI *get_MaxLuminanceInNits)(void *, float *);
    HRESULT (WINAPI *get_MinLuminanceInNits)(void *, float *);
    HRESULT (WINAPI *get_MaxAverageFullFrameLuminanceInNits)(void *, float *);
    HRESULT (WINAPI *get_SdrWhiteLevelInNits)(void *, float *);
    HRESULT (WINAPI *IsHdrMetadataFormatCurrentlySupported)(void *, int32_t, uint8_t *);
    HRESULT (WINAPI *IsAdvancedColorKindAvailable)(void *, int32_t, uint8_t *);
} IAdvColorVtbl;
typedef struct { IAdvColorVtbl *v; } IAdvColor;

typedef struct IDesignModeVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_DesignModeEnabled)(void *, uint8_t *);
} IDesignModeVtbl;
typedef struct { IDesignModeVtbl *v; } IDesignMode;

typedef struct IPackageStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Current)(void *, void **);
} IPackageStaticsVtbl;
typedef struct { IPackageStaticsVtbl *v; } IPackageStatics;

typedef struct IThreadPoolVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *RunAsync)(void *, void *, IAsyncActionC **);
} IThreadPoolVtbl;
typedef struct { IThreadPoolVtbl *v; } IThreadPool;

typedef struct IToastMgrVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateToastNotifier)(void *, void **);
    HRESULT (WINAPI *CreateToastNotifierWithId)(void *, HSTRING, void **);
    HRESULT (WINAPI *GetTemplateContent)(void *, int32_t, void **);
} IToastMgrVtbl;
typedef struct { IToastMgrVtbl *v; } IToastMgr;

typedef struct IToastFactVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateToastNotification)(void *, void *, void **);
} IToastFactVtbl;
typedef struct { IToastFactVtbl *v; } IToastFact;

typedef struct IToastNotifierVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Show)(void *, void *);
    HRESULT (WINAPI *Hide)(void *, void *);
    HRESULT (WINAPI *get_Setting)(void *, int32_t *);
} IToastNotifierVtbl;
typedef struct { IToastNotifierVtbl *v; } IToastNotifier;

typedef struct IColorHelperVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *FromArgb)(void *, uint8_t, uint8_t, uint8_t, uint8_t, WinRtColor *);
} IColorHelperVtbl;
typedef struct { IColorHelperVtbl *v; } IColorHelper;

typedef struct IJsonValVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_ValueType)(void *, int32_t *);
    HRESULT (WINAPI *Stringify)(void *, HSTRING *);
    HRESULT (WINAPI *GetString)(void *, HSTRING *);
    HRESULT (WINAPI *GetNumber)(void *, double *);
    HRESULT (WINAPI *GetBoolean)(void *, uint8_t *);
} IJsonValVtbl;
typedef struct { IJsonValVtbl *v; } IJsonVal;

typedef struct IJsonValStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Parse)(void *, HSTRING, IJsonVal **);
    HRESULT (WINAPI *TryParse)(void *, HSTRING, IJsonVal **, uint8_t *);
    HRESULT (WINAPI *CreateBooleanValue)(void *, uint8_t, IJsonVal **);
    HRESULT (WINAPI *CreateNumberValue)(void *, double, IJsonVal **);
    HRESULT (WINAPI *CreateStringValue)(void *, HSTRING, IJsonVal **);
} IJsonValStaticsVtbl;
typedef struct { IJsonValStaticsVtbl *v; } IJsonValStatics;

typedef struct IJsonObjVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetNamedValue)(void *, HSTRING, IJsonVal **);
    HRESULT (WINAPI *SetNamedValue)(void *, HSTRING, IJsonVal *);
    HRESULT (WINAPI *GetNamedObject)(void *, HSTRING, void **);
    HRESULT (WINAPI *GetNamedArray)(void *, HSTRING, void **);
    HRESULT (WINAPI *GetNamedString)(void *, HSTRING, HSTRING *);
    HRESULT (WINAPI *GetNamedNumber)(void *, HSTRING, double *);
    HRESULT (WINAPI *GetNamedBoolean)(void *, HSTRING, uint8_t *);
} IJsonObjVtbl;
typedef struct { IJsonObjVtbl *v; } IJsonObj;

typedef struct IRadioStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetRadiosAsync)(void *, IAsyncOpPtr **);
    HRESULT (WINAPI *GetDeviceSelector)(void *, HSTRING *);
    HRESULT (WINAPI *FromIdAsync)(void *, HSTRING, IAsyncOpPtr **);
    HRESULT (WINAPI *RequestAccessAsync)(void *, IAsyncOpI32 **);
} IRadioStaticsVtbl;
typedef struct { IRadioStaticsVtbl *v; } IRadioStatics;

/* Guest WorkItemHandler for ThreadPool::RunAsync */
typedef struct TestWorkHandler TestWorkHandler;
typedef struct TestWorkHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(TestWorkHandler *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TestWorkHandler *);
    ULONG   (WINAPI *Release)(TestWorkHandler *);
    HRESULT (WINAPI *Invoke)(TestWorkHandler *, IAsyncActionC *);
} TestWorkHandlerVtbl;

struct TestWorkHandler {
    const TestWorkHandlerVtbl *v;
    LONG refs;
    LONG ran;
    HANDLE ev;
    HANDLE rel_ev;
};

static HRESULT WINAPI twh_qi(TestWorkHandler *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IWorkItemHandler) || IsEqualGUID(riid, &kIID_IAgileObject)) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI twh_addref(TestWorkHandler *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI twh_release(TestWorkHandler *self)
{
    HANDLE rev = self->rel_ev;
    LONG ran = InterlockedCompareExchange(&self->ran, 0, 0);
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 1 && rev && ran != 0) SetEvent(rev);
    if (r == 0) {
        if (self->ev) CloseHandle(self->ev);
        if (rev) CloseHandle(rev);
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)r;
}
static HRESULT WINAPI twh_invoke(TestWorkHandler *self, IAsyncActionC *act)
{
    (void)act;
    InterlockedIncrement(&self->ran);
    if (self->ev) SetEvent(self->ev);
    return S_OK;
}
static const TestWorkHandlerVtbl kTwhVtbl = { twh_qi, twh_addref, twh_release, twh_invoke };

/* All 57 WinRT runtime classes + owning DLL */
static const struct { const char *dll; const WCHAR *cls; } kAll57Classes[] = {
    /* p2-2-launcher-web.md (50) */
    { "appxdeploymentclient.dll",                          L"Windows.Management.Deployment.PackageManager" },
    { "capabilityaccessmanagerclient.dll",                 L"Windows.Security.Authorization.AppCapabilityAccess.AppCapability" },
    { "cryptowinrt.dll",                                   L"Windows.Security.Cryptography.CryptographicBuffer" },
    { "cryptowinrt.dll",                                   L"Windows.Security.Credentials.KeyCredentialManager" },
    { "geolocation.dll",                                   L"Windows.Devices.Geolocation.Geolocator" },
    { "graphicscapture.dll",                               L"Windows.Graphics.Capture.GraphicsCaptureSession" },
    { "threadpoolwinrt.dll",                               L"Windows.System.Threading.ThreadPool" },
    { "windows.applicationmodel.dll",                      L"Windows.ApplicationModel.DesignMode" },
    { "windows.applicationmodel.dll",                      L"Windows.ApplicationModel.Package" },
    { "windows.devices.bluetooth.dll",                     L"Windows.Devices.Bluetooth.BluetoothAdapter" },
    { "windows.devices.bluetooth.dll",                     L"Windows.Devices.Bluetooth.BluetoothDevice" },
    { "windows.devices.bluetooth.dll",                     L"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher" },
    { "windows.devices.bluetooth.dll",                     L"Windows.Devices.Bluetooth.BluetoothLEDevice" },
    { "windows.devices.enumeration.dll",                   L"Windows.Devices.Enumeration.DeviceAccessInformation" },
    { "windows.devices.enumeration.dll",                   L"Windows.Devices.Enumeration.DeviceInformation" },
    { "windows.devices.radios.dll",                        L"Windows.Devices.Radios.Radio" },
    { "windows.devices.usb.dll",                           L"Windows.Devices.Usb.UsbDevice" },
    { "windows.globalization.dll",                         L"Windows.Globalization.ApplicationLanguages" },
    { "windows.globalization.dll",                         L"Windows.Globalization.GeographicRegion" },
    { "windows.globalization.dll",                         L"Windows.System.UserProfile.GlobalizationPreferences" },
    { "windows.globalization.dll",                         L"Windows.Globalization.Language" },
    { "windows.graphics.dll",                              L"Windows.Graphics.Display.AdvancedColorInfo" },
    { "windows.graphics.dll",                              L"Windows.Graphics.Display.DisplayInformation" },
    { "windows.media.dll",                                 L"Windows.Media.ClosedCaptioning.ClosedCaptionProperties" },
    { "windows.media.dll",                                 L"Windows.Media.Transcoding.MediaTranscoder" },
    { "windows.media.mediacontrol.dll",                    L"Windows.Media.SystemMediaTransportControls" },
    { "windows.media.playback.backgroundmediaplayer.dll",  L"Windows.Media.Playback.BackgroundMediaPlayer" },
    { "windows.media.playback.mediaplayer.dll",            L"Windows.Media.Playback.MediaPlayer" },
    { "windows.media.speech.dll",                          L"Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint" },
    { "windows.media.speech.dll",                          L"Windows.Media.SpeechRecognition.SpeechRecognizer" },
    { "windows.media.speech.dll",                          L"Windows.Media.SpeechSynthesis.SpeechSynthesizer" },
    { "windows.perception.stub.dll",                       L"Windows.Graphics.Holographic.HolographicSpace" },
    { "windows.perception.stub.dll",                       L"Windows.Perception.Spatial.SpatialAnchorExporter" },
    { "windows.perception.stub.dll",                       L"Windows.Perception.Spatial.Surfaces.SpatialSurfaceObserver" },
    { "windows.security.authentication.onlineid.dll",      L"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest" },
    { "windows.security.authentication.onlineid.dll",      L"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticator" },
    { "windows.security.credentials.ui.userconsentverifier.dll", L"Windows.Security.Credentials.UI.UserConsentVerifier" },
    { "windows.storage.applicationdata.dll",               L"Windows.Storage.ApplicationData" },
    { "windows.system.profile.systemid.dll",               L"Windows.System.Profile.SystemIdentification" },
    { "windows.system.profile.systemmanufacturers.dll",    L"Windows.System.Profile.SystemManufacturers.SmbiosInformation" },
    { "windows.ui.dll",                                    L"Windows.UI.ViewManagement.AccessibilitySettings" },
    { "windows.ui.dll",                                    L"Windows.UI.ViewManagement.InputPane" },
    { "windows.ui.dll",                                    L"Windows.UI.ViewManagement.UISettings" },
    { "windows.ui.dll",                                    L"Windows.UI.ViewManagement.UIViewSettings" },
    { "windows.ui.core.textinput.dll",                     L"Windows.UI.ViewManagement.Core.CoreInputView" },
    { "windows.ui.core.textinput.dll",                     L"Windows.UI.Text.Core.CoreTextServicesManager" },
    { "windows.ui.xaml.dll",                               L"Windows.UI.ColorHelper" },
    { "windows.web.dll",                                   L"Windows.Data.Json.JsonArray" },
    { "windows.web.dll",                                   L"Windows.Data.Json.JsonObject" },
    { "windows.web.dll",                                   L"Windows.Data.Json.JsonValue" },
    /* p3-3-com.md: wintypes (3) */
    { "wintypes.dll",                                      L"Windows.Foundation.Metadata.ApiInformation" },
    { "wintypes.dll",                                      L"Windows.Storage.Streams.DataWriter" },
    { "wintypes.dll",                                      L"Windows.Foundation.PropertyValue" },
    /* p4-other.md (4) */
    { "wpnapps.dll",                                       L"Windows.UI.Notifications.ToastNotification" },
    { "wpnapps.dll",                                       L"Windows.UI.Notifications.ToastNotificationManager" },
    { "dataexchange.dll",                                  L"Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager" },
    { "hvsimanagementapi.dll",                             L"Windows.Security.Isolation.IsolatedWindowsEnvironmentHost" },
};

static void test_all_57_activation_and_dlls(void)
{
    HSTRING foreign = make_hstr(L"Windows.NonExistent.ForeignClass");
    size_t n = sizeof(kAll57Classes) / sizeof(kAll57Classes[0]);
    CHECK(n == 57, "expected 57 classes, got %zu", n);

    for (size_t i = 0; i < n; i++) {
        HSTRING cls = make_hstr(kAll57Classes[i].cls);
        IActFact *af = NULL;
        HRESULT hr = fn_RoGetActivationFactory(cls, &kIID_IActivationFactory, (void **)&af);
        int win26100_unreg = !wcscmp(kAll57Classes[i].cls, L"Windows.Graphics.Display.AdvancedColorInfo") ||
                             !wcscmp(kAll57Classes[i].cls, L"Windows.Security.Isolation.IsolatedWindowsEnvironmentHost");
        int win26100_sta_only = !wcscmp(kAll57Classes[i].cls, L"Windows.UI.ViewManagement.InputPane");
        if (win26100_unreg) {
            CHECK(hr == REGDB_E_CLASSNOTREG && af == NULL, "RoGetActivationFactory(%ls) expected REGDB_E_CLASSNOTREG, got 0x%08lx", kAll57Classes[i].cls, (unsigned long)hr);
        } else if (win26100_sta_only) {
            CHECK(hr == (HRESULT)0x8000001D /* RO_E_UNSUPPORTED_FROM_MTA */ && af == NULL,
                  "RoGetActivationFactory(%ls) expected RO_E_UNSUPPORTED_FROM_MTA, got 0x%08lx", kAll57Classes[i].cls, (unsigned long)hr);
        } else {
            CHECK(hr == S_OK && af != NULL, "RoGetActivationFactory(%ls) failed hr=0x%08lx", kAll57Classes[i].cls, (unsigned long)hr);
        }
        if (af) {
            /* Verify canonical IUnknown identity + IAgileObject + GetRuntimeClassName + E_NOINTERFACE */
            void *u1 = NULL, *ag = NULL, *bad = (void *)0x1234;
            CHECK(af->v->base.QueryInterface(af, &kIID_IUnknown, &u1) == S_OK && u1 == (void *)af,
                  "IUnknown identity failed for %ls", kAll57Classes[i].cls);
            int non_agile = !wcscmp(kAll57Classes[i].cls, L"Windows.Media.Playback.MediaPlayer") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Media.ClosedCaptioning.ClosedCaptionProperties") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Media.Transcoding.MediaTranscoder") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.System.Profile.SystemIdentification") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.UI.ViewManagement.AccessibilitySettings") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.UI.ViewManagement.UISettings") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Devices.Enumeration.DeviceAccessInformation") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Devices.Enumeration.DeviceInformation") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Management.Deployment.PackageManager") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.Security.Credentials.UI.UserConsentVerifier") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.UI.Notifications.ToastNotification") ||
                            !wcscmp(kAll57Classes[i].cls, L"Windows.UI.Notifications.ToastNotificationManager");
            if (non_agile) {
                CHECK(af->v->base.QueryInterface(af, &kIID_IAgileObject, &ag) == E_NOINTERFACE && ag == NULL,
                      "non-agile factory QI failed for %ls", kAll57Classes[i].cls);
            } else {
                CHECK(af->v->base.QueryInterface(af, &kIID_IAgileObject, &ag) == S_OK && ag != NULL,
                      "IAgileObject QI failed for %ls", kAll57Classes[i].cls);
            }
            CHECK(af->v->base.QueryInterface(af, &kIID_Invalid, &bad) == E_NOINTERFACE && bad == NULL,
                  "E_NOINTERFACE failed for %ls", kAll57Classes[i].cls);
            CHECK(af->v->base.QueryInterface(af, &kIID_IUnknown, NULL) == E_POINTER,
                  "QI NULL out failed for %ls", kAll57Classes[i].cls);
            /* Win11 26100 (sweep102 ro_fac6/winrt_stor/winrt_ui/winrt_dmg): activation factories return E_ILLEGAL_METHOD_CALL with *rcn=NULL. */
            HSTRING rcn = (HSTRING)(uintptr_t)0x1;
            CHECK(af->v->base.GetRuntimeClassName(af, &rcn) == (HRESULT)0x8000000E && rcn == NULL,
                  "factory GetRuntimeClassName expected E_ILLEGAL_METHOD_CALL for %ls", kAll57Classes[i].cls);
            if (u1) ((IInsp *)u1)->v->Release(u1);
            if (ag) ((IInsp *)ag)->v->Release(ag);
            af->v->base.Release(af);
        }

        /* Verify owning DLL exports DllGetActivationFactory + DllCanUnloadNow and filters foreign classes */
        HMODULE mod = LoadLibraryA(kAll57Classes[i].dll);
        CHECK(mod != NULL, "LoadLibraryA(%s) failed err=%lu", kAll57Classes[i].dll, (unsigned long)GetLastError());
        if (mod) {
            pfn_DllGetActivationFactory gaft = (pfn_DllGetActivationFactory)GetProcAddress(mod, "DllGetActivationFactory");
            pfn_DllCanUnloadNow cun = (pfn_DllCanUnloadNow)GetProcAddress(mod, "DllCanUnloadNow");
            CHECK(gaft != NULL, "%s missing DllGetActivationFactory", kAll57Classes[i].dll);
            CHECK(cun != NULL && cun() == S_FALSE, "%s DllCanUnloadNow != S_FALSE", kAll57Classes[i].dll);
            if (gaft) {
                void *df = NULL;
                hr = gaft(cls, &df);
                CHECK(hr == S_OK && df != NULL, "%s!DllGetActivationFactory(%ls) failed hr=0x%08lx",
                      kAll57Classes[i].dll, kAll57Classes[i].cls, (unsigned long)hr);
                if (df) ((IInsp *)df)->v->Release(df);
                void *ff = (void *)0x1234;
                hr = gaft(foreign, &ff);
                CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && ff == NULL,
                      "%s!DllGetActivationFactory(foreign) expected CLASS_E_CLASSNOTAVAILABLE, got 0x%08lx",
                      kAll57Classes[i].dll, (unsigned long)hr);
                CHECK(gaft(cls, NULL) == E_POINTER, "%s!DllGetActivationFactory(NULL) expected E_POINTER", kAll57Classes[i].dll);
            }
        }
        fn_WindowsDeleteString(cls);
    }
    fn_WindowsDeleteString(foreign);
}

static void test_api_information(void)
{
    HSTRING cls = make_hstr(L"Windows.Foundation.Metadata.ApiInformation");
    IApiInfo *ai = NULL;
    CHECK(fn_RoGetActivationFactory(cls, &kIID_IApiInfoStatics, (void **)&ai) == S_OK && ai != NULL, "ApiInformation factory");
    if (ai) {
        HSTRING t1 = make_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        HSTRING t2 = make_hstr(L"Windows.Fake.DoesNotExist");
        HSTRING m1 = make_hstr(L"GenerateRandom");
        HSTRING uac = make_hstr(L"Windows.Foundation.UniversalApiContract");
        uint8_t yes = 0;

        CHECK(ai->v->IsTypePresent(ai, t1, &yes) == S_OK && yes == 1, "IsTypePresent(CryptographicBuffer)");
        CHECK(ai->v->IsTypePresent(ai, t2, &yes) == S_OK && yes == 0, "IsTypePresent(DoesNotExist)");
        CHECK(ai->v->IsMethodPresent(ai, t1, m1, &yes) == S_OK && yes == 1, "IsMethodPresent");
        CHECK(ai->v->IsPropertyPresent(ai, t1, m1, &yes) == S_OK && yes == 1, "IsPropertyPresent");
        CHECK(ai->v->IsApiContractPresentByMajor(ai, uac, 10, &yes) == S_OK && yes == 1, "UniversalApiContract 10");
        CHECK(ai->v->IsApiContractPresentByMajor(ai, uac, 99, &yes) == S_OK && yes == 0, "UniversalApiContract 99");
        CHECK(ai->v->IsApiContractPresentByMajorAndMinor(ai, uac, 15, 0, &yes) == S_OK && yes == 1, "UniversalApiContract 15.0");
        CHECK(ai->v->IsApiContractPresentByMajorAndMinor(ai, uac, 19, 0, &yes) == S_OK && yes == 1, "UniversalApiContract 19.0");
        CHECK(ai->v->IsApiContractPresentByMajorAndMinor(ai, uac, 19, 1, &yes) == S_OK && yes == 0, "UniversalApiContract 19.1");
        CHECK(ai->v->IsTypePresent(ai, t1, NULL) == E_POINTER, "ApiInformation NULL out");

        fn_WindowsDeleteString(t1); fn_WindowsDeleteString(t2);
        fn_WindowsDeleteString(m1); fn_WindowsDeleteString(uac);
        ai->v->base.Release(ai);
    }
    fn_WindowsDeleteString(cls);
}

static void test_property_value(void)
{
    HSTRING cls = make_hstr(L"Windows.Foundation.PropertyValue");
    IPropValStatics *pvs = NULL;
    CHECK(fn_RoGetActivationFactory(cls, &kIID_IPropValStatics, (void **)&pvs) == S_OK && pvs != NULL, "PropertyValue factory");
    if (pvs) {
        void *insp = NULL;
        CHECK(pvs->v->CreateInt32(pvs, -4242, &insp) == S_OK && insp != NULL, "CreateInt32");
        if (insp) {
            IPropVal *pv = NULL;
            CHECK(((IInsp *)insp)->v->QueryInterface(insp, &kIID_IPropVal, (void **)&pv) == S_OK && pv != NULL, "QI IPropertyValue");
            if (pv) {
                int32_t t = -1, v = 0; uint8_t num = 0;
                CHECK(pv->v->get_Type(pv, &t) == S_OK && t == 4, "PropertyType Int32");
                CHECK(pv->v->get_IsNumericScalar(pv, &num) == S_OK && num == 0, "IsNumericScalar");
                CHECK(pv->v->GetInt32(pv, &v) == S_OK && v == -4242, "GetInt32 value");
                pv->v->base.Release(pv);
            }
            ((IInsp *)insp)->v->Release(insp);
        }
        HSTRING s = make_hstr(L"hello-winrt");
        insp = NULL;
        CHECK(pvs->v->CreateString(pvs, s, &insp) == S_OK && insp != NULL, "CreateString");
        if (insp) {
            IPropVal *pv = NULL;
            if (((IInsp *)insp)->v->QueryInterface(insp, &kIID_IPropVal, (void **)&pv) == S_OK && pv) {
                HSTRING out = NULL;
                CHECK(pv->v->GetString(pv, &out) == S_OK && hstr_eq(out, L"hello-winrt"), "GetString value");
                if (out) fn_WindowsDeleteString(out);
                pv->v->base.Release(pv);
            }
            ((IInsp *)insp)->v->Release(insp);
        }
        fn_WindowsDeleteString(s);
        pvs->v->base.Release(pvs);
    }
    fn_WindowsDeleteString(cls);
}

static void test_data_writer(void)
{
    HSTRING cls = make_hstr(L"Windows.Storage.Streams.DataWriter");
    void *insp = NULL;
    CHECK(fn_RoActivateInstance(cls, &insp) == S_OK && insp != NULL, "RoActivateInstance(DataWriter)");
    if (insp) {
        IDataWriterC *dw = NULL;
        CHECK(((IInsp *)insp)->v->QueryInterface(insp, &kIID_IDataWriter, (void **)&dw) == S_OK && dw != NULL, "QI IDataWriter");
        if (dw) {
            CHECK(dw->v->put_ByteOrder(dw, 1 /* BigEndian */) == S_OK, "put_ByteOrder BE");
            CHECK(dw->v->WriteUInt16(dw, 0x1234) == S_OK, "WriteUInt16 BE");
            CHECK(dw->v->WriteUInt32(dw, 0xAABBCCDDu) == S_OK, "WriteUInt32 BE");
            CHECK(dw->v->put_UnicodeEncoding(dw, 0 /* Utf8 */) == S_OK, "put_UnicodeEncoding UTF8");
            HSTRING hi = make_hstr(L"Hi!");
            uint32_t cu = 0;
            CHECK(dw->v->WriteString(dw, hi, &cu) == S_OK && cu == 3, "WriteString UTF8");
            fn_WindowsDeleteString(hi);

            uint32_t unstored = 0;
            CHECK(dw->v->get_UnstoredBufferLength(dw, &unstored) == S_OK && unstored == 9, "UnstoredBufferLength=9");
            IBuf *buf = NULL;
            CHECK(dw->v->DetachBuffer(dw, &buf) == S_OK && buf != NULL, "DetachBuffer");
            if (buf) {
                uint32_t len = 0;
                CHECK(buf->v->get_Length(buf, &len) == S_OK && len == 9, "IBuffer.Length=9");
                IBufBA *ba = NULL;
                CHECK(buf->v->base.QueryInterface(buf, &kIID_IBufferByteAccess, (void **)&ba) == S_OK && ba != NULL, "QI IBufferByteAccess");
                if (ba) {
                    uint8_t *p = NULL;
                    CHECK(ba->v->Buffer(ba, &p) == S_OK && p != NULL, "Buffer()");
                    if (p) {
                        static const uint8_t exp[9] = { 0x12, 0x34, 0xAA, 0xBB, 0xCC, 0xDD, 'H', 'i', '!' };
                        CHECK(memcmp(p, exp, 9) == 0, "DataWriter detached bytes match");
                    }
                    ba->v->Release(ba);
                }
                buf->v->base.Release(buf);
            }
            CHECK(dw->v->get_UnstoredBufferLength(dw, &unstored) == S_OK && unstored == 0, "UnstoredBufferLength=0 after detach");
            CHECK(dw->v->DetachBuffer(dw, NULL) == E_POINTER, "DetachBuffer NULL out");
            dw->v->base.Release(dw);
        }
        ((IInsp *)insp)->v->Release(insp);
    }
    fn_WindowsDeleteString(cls);
}

static void test_cryptographic_buffer(void)
{
    HSTRING cls = make_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
    ICryptoBuf *cb = NULL;
    CHECK(fn_RoGetActivationFactory(cls, &kIID_ICryptoBufStatics, (void **)&cb) == S_OK && cb != NULL, "CryptographicBuffer factory");
    if (cb) {
        IBuf *rnd = NULL;
        CHECK(cb->v->GenerateRandom(cb, 32, &rnd) == S_OK && rnd != NULL, "GenerateRandom(32)");
        if (rnd) {
            uint32_t len = 0;
            CHECK(rnd->v->get_Length(rnd, &len) == S_OK && len == 32, "Random len=32");
            rnd->v->base.Release(rnd);
        }
        uint32_t rnum = 0;
        CHECK(cb->v->GenerateRandomNumber(cb, &rnum) == S_OK, "GenerateRandomNumber");

        static const uint8_t raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        IBuf *b1 = NULL, *b2 = NULL, *b3 = NULL;
        CHECK(cb->v->CreateFromByteArray(cb, 4, raw, &b1) == S_OK && b1 != NULL, "CreateFromByteArray");
        HSTRING hex = NULL, b64 = NULL;
        CHECK(cb->v->EncodeToHexString(cb, b1, &hex) == S_OK && hstr_eq(hex, L"deadbeef"), "EncodeToHexString");
        CHECK(cb->v->DecodeFromHexString(cb, hex, &b2) == S_OK && b2 != NULL, "DecodeFromHexString");
        uint8_t eq = 0;
        CHECK(cb->v->Compare(cb, b1, b2, &eq) == S_OK && eq == 1, "Compare equal");
        CHECK(cb->v->EncodeToBase64String(cb, b1, &b64) == S_OK && hstr_eq(b64, L"3q2+7w=="), "EncodeToBase64String");
        CHECK(cb->v->DecodeFromBase64String(cb, b64, &b3) == S_OK && b3 != NULL, "DecodeFromBase64String");
        CHECK(cb->v->Compare(cb, b1, b3, &eq) == S_OK && eq == 1, "Compare base64 roundtrip");

        uint32_t csz = 0; uint8_t *copy = NULL;
        CHECK(cb->v->CopyToByteArray(cb, b1, &csz, &copy) == S_OK && csz == 4 && copy && memcmp(copy, raw, 4) == 0, "CopyToByteArray");
        if (copy) CoTaskMemFree(copy);

        HSTRING txt = make_hstr(L"Titania");
        IBuf *tb = NULL; HSTRING back = NULL;
        CHECK(cb->v->ConvertStringToBinary(cb, txt, 0 /* Utf8 */, &tb) == S_OK && tb != NULL, "ConvertStringToBinary UTF8");
        CHECK(cb->v->ConvertBinaryToString(cb, 0 /* Utf8 */, tb, &back) == S_OK && hstr_eq(back, L"Titania"), "ConvertBinaryToString UTF8");
        if (tb) tb->v->base.Release(tb);
        if (back) fn_WindowsDeleteString(back);
        fn_WindowsDeleteString(txt);

        if (hex) fn_WindowsDeleteString(hex);
        if (b64) fn_WindowsDeleteString(b64);
        if (b1) b1->v->base.Release(b1);
        if (b2) b2->v->base.Release(b2);
        if (b3) b3->v->base.Release(b3);
        cb->v->base.Release(cb);
    }
    fn_WindowsDeleteString(cls);
}

static void test_globalization_graphics_appmodel(void)
{
    /* Language */
    HSTRING lcls = make_hstr(L"Windows.Globalization.Language");
    ILangStatics *ls = NULL;
    ILangFactory *lf = NULL;
    CHECK(fn_RoGetActivationFactory(lcls, &kIID_ILangStatics, (void **)&ls) == S_OK && ls != NULL, "ILanguageStatics");
    CHECK(fn_RoGetActivationFactory(lcls, &kIID_ILangFactory, (void **)&lf) == S_OK && lf != NULL, "ILanguageFactory");
    if (ls && lf) {
        HSTRING enus = make_hstr(L"en-US");
        HSTRING bad = make_hstr(L"123-bad!");
        uint8_t wf = 0;
        CHECK(ls->v->IsWellFormed(ls, enus, &wf) == S_OK && wf == 1, "IsWellFormed(en-US)");
        CHECK(ls->v->IsWellFormed(ls, bad, &wf) == S_OK && wf == 0, "IsWellFormed(bad)");
        ILang *lang = NULL;
        CHECK(lf->v->CreateLanguage(lf, enus, &lang) == S_OK && lang != NULL, "CreateLanguage(en-US)");
        if (lang) {
            HSTRING tag = NULL, scr = NULL;
            CHECK(lang->v->get_LanguageTag(lang, &tag) == S_OK && hstr_eq(tag, L"en-US"), "LanguageTag=en-US");
            CHECK(lang->v->get_Script(lang, &scr) == S_OK && hstr_eq(scr, L"Latn"), "Script=Latn");
            if (tag) fn_WindowsDeleteString(tag);
            if (scr) fn_WindowsDeleteString(scr);
            lang->v->base.Release(lang);
        }
        fn_WindowsDeleteString(enus); fn_WindowsDeleteString(bad);
    }
    if (ls) ls->v->base.Release(ls);
    if (lf) lf->v->base.Release(lf);
    fn_WindowsDeleteString(lcls);

    /* GeographicRegion */
    HSTRING gcls = make_hstr(L"Windows.Globalization.GeographicRegion");
    void *ginsp = NULL;
    CHECK(fn_RoActivateInstance(gcls, &ginsp) == S_OK && ginsp != NULL, "ActivateInstance(GeographicRegion)");
    if (ginsp) {
        IGeoReg *gr = NULL;
        if (((IInsp *)ginsp)->v->QueryInterface(ginsp, &kIID_IGeoReg, (void **)&gr) == S_OK && gr) {
            HSTRING c2 = NULL, c3 = NULL;
            CHECK(gr->v->get_CodeTwoLetter(gr, &c2) == S_OK && hstr_eq(c2, L"US"), "GeoRegion US");
            CHECK(gr->v->get_CodeThreeLetter(gr, &c3) == S_OK && hstr_eq(c3, L"USA"), "GeoRegion USA");
            if (c2) fn_WindowsDeleteString(c2);
            if (c3) fn_WindowsDeleteString(c3);
            gr->v->base.Release(gr);
        }
        ((IInsp *)ginsp)->v->Release(ginsp);
    }
    fn_WindowsDeleteString(gcls);

    /* DisplayInformation + AdvancedColorInfo */
    HSTRING dcls = make_hstr(L"Windows.Graphics.Display.DisplayInformation");
    IDispInfoStatics *ds = NULL;
    CHECK(fn_RoGetActivationFactory(dcls, &kIID_IDispInfoStatics, (void **)&ds) == S_OK && ds != NULL, "IDisplayInformationStatics");
    if (ds) {
        IDispInfo *di = NULL;
        CHECK(ds->v->GetForCurrentView(ds, (void **)&di) == S_OK && di != NULL, "DisplayInformation::GetForCurrentView");
        if (di) {
            float dpi = 0.0f; int32_t scale = 0;
            CHECK(di->v->get_LogicalDpi(di, &dpi) == S_OK && dpi == 96.0f, "LogicalDpi=96");
            CHECK(di->v->get_ResolutionScale(di, &scale) == S_OK && scale == 100, "ResolutionScale=100");
            IDispInfo4 *d4 = NULL;
            if (di->v->base.QueryInterface(di, &kIID_IDispInfo4, (void **)&d4) == S_OK && d4) {
                uint32_t w = 0, h = 0;
                CHECK(d4->v->get_ScreenWidthInRawPixels(d4, &w) == S_OK && w > 0, "ScreenWidth>0");
                CHECK(d4->v->get_ScreenHeightInRawPixels(d4, &h) == S_OK && h > 0, "ScreenHeight>0");
                d4->v->base.Release(d4);
            }
            IDispInfo5 *d5 = NULL;
            if (di->v->base.QueryInterface(di, &kIID_IDispInfo5, (void **)&d5) == S_OK && d5) {
                IAdvColor *aci = NULL;
                CHECK(d5->v->GetAdvancedColorInfo(d5, (void **)&aci) == S_OK && aci != NULL, "GetAdvancedColorInfo");
                if (aci) {
                    int32_t kind = -1; float nits = 0.0f; uint8_t avail = 0;
                    CHECK(aci->v->get_CurrentAdvancedColorKind(aci, &kind) == S_OK && kind == 0, "SDR kind");
                    CHECK(aci->v->get_SdrWhiteLevelInNits(aci, &nits) == S_OK && nits == 80.0f, "SDR 80 nits");
                    CHECK(aci->v->IsAdvancedColorKindAvailable(aci, 0, &avail) == S_OK && avail == 1, "SDR available");
                    aci->v->base.Release(aci);
                }
                d5->v->base.Release(d5);
            }
            di->v->base.Release(di);
        }
        ds->v->base.Release(ds);
    }
    fn_WindowsDeleteString(dcls);

    /* DesignMode + Package */
    HSTRING dmcls = make_hstr(L"Windows.ApplicationModel.DesignMode");
    IDesignMode *dm = NULL;
    CHECK(fn_RoGetActivationFactory(dmcls, &kIID_IDesignModeStatics, (void **)&dm) == S_OK && dm != NULL, "IDesignModeStatics");
    if (dm) {
        uint8_t en = 1;
        CHECK(dm->v->get_DesignModeEnabled(dm, &en) == S_OK && en == 0, "DesignModeEnabled=FALSE");
        dm->v->base.Release(dm);
    }
    fn_WindowsDeleteString(dmcls);

    HSTRING pkcls = make_hstr(L"Windows.ApplicationModel.Package");
    IPackageStatics *ps = NULL;
    CHECK(fn_RoGetActivationFactory(pkcls, &kIID_IPackageStatics, (void **)&ps) == S_OK && ps != NULL, "IPackageStatics");
    if (ps) {
        void *cur = (void *)0x1234;
        HRESULT hr = ps->v->get_Current(ps, &cur);
        CHECK(hr == (HRESULT)0x80073D54 && cur == NULL, "Package::Current unpackaged hr=0x%08lx", (unsigned long)hr);
        ps->v->base.Release(ps);
    }
    fn_WindowsDeleteString(pkcls);
}

static void test_threadpool_toast_json_color_radio(void)
{
    /* ThreadPool::RunAsync */
    HSTRING tpcls = make_hstr(L"Windows.System.Threading.ThreadPool");
    IThreadPool *tp = NULL;
    CHECK(fn_RoGetActivationFactory(tpcls, &kIID_IThreadPoolStatics, (void **)&tp) == S_OK && tp != NULL, "IThreadPoolStatics");
    if (tp) {
        TestWorkHandler *wh = (TestWorkHandler *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*wh));
        CHECK(wh != NULL, "HeapAlloc TestWorkHandler");
        if (wh) {
            wh->v = &kTwhVtbl;
            wh->refs = 1;
            wh->ran = 0;
            wh->ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            wh->rel_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            IAsyncActionC *act = NULL;
            CHECK(tp->v->RunAsync(tp, wh, &act) == S_OK && act != NULL, "ThreadPool::RunAsync");
            if (act) {
                DWORD wr = WaitForSingleObject(wh->ev, 5000);
                CHECK(wr == WAIT_OBJECT_0 && wh->ran == 1, "WorkItemHandler executed");
                WaitForSingleObject(wh->rel_ev, 5000);
                act->v->base.Release(act);
            }
            wh->v->Release(wh);
        }
        tp->v->base.Release(tp);
    }
    fn_WindowsDeleteString(tpcls);

    /* ToastNotificationManager + ToastNotification */
    HSTRING tmcls = make_hstr(L"Windows.UI.Notifications.ToastNotificationManager");
    HSTRING tncls = make_hstr(L"Windows.UI.Notifications.ToastNotification");
    IToastMgr *tm = NULL;
    IToastFact *tf = NULL;
    CHECK(fn_RoGetActivationFactory(tmcls, &kIID_IToastMgrStatics, (void **)&tm) == S_OK && tm != NULL, "IToastNotificationManagerStatics");
    CHECK(fn_RoGetActivationFactory(tncls, &kIID_IToastFactory, (void **)&tf) == S_OK && tf != NULL, "IToastNotificationFactory");
    if (tm && tf) {
        void *doc = NULL; void *toast = NULL; IToastNotifier *notif = NULL;
        CHECK(tm->v->GetTemplateContent(tm, 0, &doc) == S_OK && doc != NULL, "GetTemplateContent");
        CHECK(tf->v->CreateToastNotification(tf, doc, &toast) == S_OK && toast != NULL, "CreateToastNotification");
        CHECK(tm->v->CreateToastNotifier(tm, (void **)&notif) == S_OK && notif != NULL, "CreateToastNotifier");
        if (notif && toast) {
            int32_t st = -1;
            CHECK(notif->v->get_Setting(notif, &st) == S_OK && st == 0, "ToastNotifier::Setting=Enabled");
            CHECK(notif->v->Show(notif, toast) == S_OK, "ToastNotifier::Show");
        }
        if (notif) notif->v->base.Release(notif);
        if (toast) ((IInsp *)toast)->v->Release(toast);
        if (doc) ((IInsp *)doc)->v->Release(doc);
    }
    if (tm) tm->v->base.Release(tm);
    if (tf) tf->v->base.Release(tf);
    fn_WindowsDeleteString(tmcls); fn_WindowsDeleteString(tncls);

    /* ColorHelper */
    HSTRING ccls = make_hstr(L"Windows.UI.ColorHelper");
    IColorHelper *ch = NULL;
    CHECK(fn_RoGetActivationFactory(ccls, &kIID_IColorHelperStatics, (void **)&ch) == S_OK && ch != NULL, "IColorHelperStatics");
    if (ch) {
        WinRtColor c = { 0, 0, 0, 0 };
        CHECK(ch->v->FromArgb(ch, 255, 10, 20, 30, &c) == S_OK && c.A == 255 && c.R == 10 && c.G == 20 && c.B == 30, "ColorHelper::FromArgb");
        ch->v->base.Release(ch);
    }
    fn_WindowsDeleteString(ccls);

    /* JsonValue + JsonObject */
    HSTRING jvcls = make_hstr(L"Windows.Data.Json.JsonValue");
    HSTRING jocls = make_hstr(L"Windows.Data.Json.JsonObject");
    IJsonValStatics *jvs = NULL;
    void *joinsp = NULL;
    CHECK(fn_RoGetActivationFactory(jvcls, &kIID_IJsonValueStatics, (void **)&jvs) == S_OK && jvs != NULL, "IJsonValueStatics");
    CHECK(fn_RoActivateInstance(jocls, &joinsp) == S_OK && joinsp != NULL, "ActivateInstance(JsonObject)");
    if (jvs && joinsp) {
        IJsonObj *jo = NULL;
        if (((IInsp *)joinsp)->v->QueryInterface(joinsp, &kIID_IJsonObject, (void **)&jo) == S_OK && jo) {
            HSTRING k = make_hstr(L"score");
            IJsonVal *num = NULL;
            CHECK(jvs->v->CreateNumberValue(jvs, 42.5, &num) == S_OK && num != NULL, "CreateNumberValue");
            CHECK(jo->v->SetNamedValue(jo, k, num) == S_OK, "SetNamedValue");
            double got = 0.0;
            CHECK(jo->v->GetNamedNumber(jo, k, &got) == S_OK && got == 42.5, "GetNamedNumber");
            if (num) num->v->base.Release(num);
            fn_WindowsDeleteString(k);
            jo->v->base.Release(jo);
        }
    }
    if (joinsp) ((IInsp *)joinsp)->v->Release(joinsp);
    if (jvs) jvs->v->base.Release(jvs);
    fn_WindowsDeleteString(jvcls); fn_WindowsDeleteString(jocls);

    /* Radio::RequestAccessAsync */
    HSTRING rcls = make_hstr(L"Windows.Devices.Radios.Radio");
    IRadioStatics *rs = NULL;
    CHECK(fn_RoGetActivationFactory(rcls, &kIID_IRadioStatics, (void **)&rs) == S_OK && rs != NULL, "IRadioStatics");
    if (rs) {
        IAsyncOpI32 *op = NULL;
        CHECK(rs->v->RequestAccessAsync(rs, &op) == S_OK && op != NULL, "Radio::RequestAccessAsync");
        if (op) {
            int32_t access = -1;
            CHECK(op->v->GetResults(op, &access) == S_OK && access == 1, "RadioAccessStatus=Allowed");
            op->v->base.Release(op);
        }
        rs->v->base.Release(rs);
    }
    fn_WindowsDeleteString(rcls);
}

/* --- R2 Regression Test Vtables & Helpers (C1/C2/C3/H1/H2/H3/H4/M1/M2/M3/L2/L3) --- */
typedef struct IXmlDocVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Doctype)(void *, void **);
    HRESULT (WINAPI *get_Implementation)(void *, void **);
    HRESULT (WINAPI *get_DocumentElement)(void *, void **);
    HRESULT (WINAPI *CreateElement)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateDocumentFragment)(void *, void **);
    HRESULT (WINAPI *CreateTextNode)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateComment)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateProcessingInstruction)(void *, HSTRING, HSTRING, void **);
    HRESULT (WINAPI *CreateAttribute)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateEntityReference)(void *, HSTRING, void **);
    HRESULT (WINAPI *GetElementsByTagName)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateCDataSection)(void *, HSTRING, void **);
    HRESULT (WINAPI *get_DocumentUri)(void *, HSTRING *);
    HRESULT (WINAPI *CreateAttributeNS)(void *, void *, HSTRING, void **);
    HRESULT (WINAPI *CreateElementNS)(void *, void *, HSTRING, void **);
    HRESULT (WINAPI *GetElementById)(void *, HSTRING, void **);
    HRESULT (WINAPI *ImportNode)(void *, void *, uint8_t, void **);
} IXmlDocVtbl;
typedef struct { IXmlDocVtbl *v; } IXmlDocC;

typedef struct IVecStrVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, HSTRING *);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *GetView)(void *, IVecViewStr **);
    HRESULT (WINAPI *IndexOf)(void *, HSTRING, uint32_t *, uint8_t *);
    HRESULT (WINAPI *SetAt)(void *, uint32_t, HSTRING);
    HRESULT (WINAPI *InsertAt)(void *, uint32_t, HSTRING);
    HRESULT (WINAPI *RemoveAt)(void *, uint32_t);
    HRESULT (WINAPI *Append)(void *, HSTRING);
    HRESULT (WINAPI *RemoveAtEnd)(void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, HSTRING *, uint32_t *);
    HRESULT (WINAPI *ReplaceAll)(void *, uint32_t, const HSTRING *);
} IVecStrVtbl;
typedef struct { IVecStrVtbl *v; } IVecStr;

typedef struct ISpeechRecListVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Commands)(void *, IVecStr **);
} ISpeechRecListVtbl;
typedef struct { ISpeechRecListVtbl *v; } ISpeechRecList;

typedef struct ISpeechRecListFactVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Create)(void *, void *, ISpeechRecList **);
    HRESULT (WINAPI *CreateWithTag)(void *, void *, HSTRING, ISpeechRecList **);
} ISpeechRecListFactVtbl;
typedef struct { ISpeechRecListFactVtbl *v; } ISpeechRecListFact;

typedef struct IClosableVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Close)(void *);
} IClosableVtbl;
typedef struct { IClosableVtbl *v; } IClosableC;

typedef struct IGeolocatorVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_DesiredAccuracy)(void *, int32_t *);
    HRESULT (WINAPI *put_DesiredAccuracy)(void *, int32_t);
    HRESULT (WINAPI *get_MovementThreshold)(void *, double *);
    HRESULT (WINAPI *put_MovementThreshold)(void *, double);
    HRESULT (WINAPI *get_ReportInterval)(void *, uint32_t *);
    HRESULT (WINAPI *put_ReportInterval)(void *, uint32_t);
    HRESULT (WINAPI *get_LocationStatus)(void *, int32_t *);
} IGeolocatorVtbl;
typedef struct { IGeolocatorVtbl *v; } IGeolocatorC;

typedef struct IUserConsentVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CheckAvailabilityAsync)(void *, IAsyncOpI32 **);
    HRESULT (WINAPI *RequestVerificationAsync)(void *, HSTRING, IAsyncOpI32 **);
} IUserConsentVtbl;
typedef struct { IUserConsentVtbl *v; } IUserConsentC;

typedef struct ICoreInputViewVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *add_OcclusionsChanged)(void *, void *, EventRegistrationToken *);
    HRESULT (WINAPI *remove_OcclusionsChanged)(void *, EventRegistrationToken);
    HRESULT (WINAPI *GetCoreInputViewOcclusions)(void *, void **);
    HRESULT (WINAPI *TryShowPrimaryView)(void *, uint8_t *);
    HRESULT (WINAPI *TryHidePrimaryView)(void *, uint8_t *);
} ICoreInputViewVtbl;
typedef struct { ICoreInputViewVtbl *v; } ICoreInputViewC;

typedef struct ICoreInputViewStatVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetForCurrentView)(void *, ICoreInputViewC **);
} ICoreInputViewStatVtbl;
typedef struct { ICoreInputViewStatVtbl *v; } ICoreInputViewStat;

typedef struct IPackageMgrVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *AddPackageAsync)(void *, void *, void *, uint32_t, void **);
    HRESULT (WINAPI *UpdatePackageAsync)(void *, void *, void *, uint32_t, void **);
    HRESULT (WINAPI *RemovePackageAsync)(void *, HSTRING, void **);
    HRESULT (WINAPI *StagePackageAsync)(void *, void *, void *, void **);
    HRESULT (WINAPI *RegisterPackageAsync)(void *, void *, void *, uint32_t, void **);
    HRESULT (WINAPI *FindPackages)(void *, void **);
} IPackageMgrVtbl;
typedef struct { IPackageMgrVtbl *v; } IPackageMgrC;

typedef struct IIsoHostStatVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_IsReady)(void *, uint8_t *);
    HRESULT (WINAPI *get_HostErrors)(void *, void **);
} IIsoHostStatVtbl;
typedef struct { IIsoHostStatVtbl *v; } IIsoHostStat;

typedef struct IIterableVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *First)(void *, void **);
} IIterableVtbl;
typedef struct { IIterableVtbl *v; } IIterableC;

typedef struct IIteratorVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Current)(void *, void **);
    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
} IIteratorVtbl;
typedef struct { IIteratorVtbl *v; } IIteratorC;

typedef struct IMediaPlayerVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_AutoPlay)(void *, uint8_t *);
    HRESULT (WINAPI *put_AutoPlay)(void *, uint8_t);
    HRESULT (WINAPI *get_NaturalDuration)(void *, WinRtTimeSpan *);
    HRESULT (WINAPI *get_Position)(void *, WinRtTimeSpan *);
    HRESULT (WINAPI *put_Position)(void *, WinRtTimeSpan);
    HRESULT (WINAPI *get_BufferingProgress)(void *, double *);
    HRESULT (WINAPI *get_CurrentState)(void *, int32_t *);
    HRESULT (WINAPI *get_CanSeek)(void *, uint8_t *);
    HRESULT (WINAPI *get_CanPause)(void *, uint8_t *);
    HRESULT (WINAPI *get_IsLoopingEnabled)(void *, uint8_t *);
    HRESULT (WINAPI *put_IsLoopingEnabled)(void *, uint8_t);
    HRESULT (WINAPI *get_IsProtected)(void *, uint8_t *);
    HRESULT (WINAPI *get_IsMuted)(void *, uint8_t *);
    HRESULT (WINAPI *put_IsMuted)(void *, uint8_t);
    HRESULT (WINAPI *get_PlaybackRate)(void *, double *);
    HRESULT (WINAPI *put_PlaybackRate)(void *, double);
    HRESULT (WINAPI *get_Volume)(void *, double *);
    HRESULT (WINAPI *put_Volume)(void *, double);
} IMediaPlayerVtbl;
typedef struct { IMediaPlayerVtbl *v; } IMediaPlayerC;

/* Blocking WorkItemHandler + CompletedHandler for C3 / M3 tests */
typedef struct GatedWorkHandler GatedWorkHandler;
typedef struct GatedWorkHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(GatedWorkHandler *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(GatedWorkHandler *);
    ULONG   (WINAPI *Release)(GatedWorkHandler *);
    HRESULT (WINAPI *Invoke)(GatedWorkHandler *, IAsyncActionC *);
} GatedWorkHandlerVtbl;
struct GatedWorkHandler {
    const GatedWorkHandlerVtbl *v;
    LONG refs;
    HANDLE entered_ev;
    HANDLE release_ev;
};
static HRESULT WINAPI gwh_qi(GatedWorkHandler *s, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IWorkItemHandler) || IsEqualGUID(riid, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gwh_addref(GatedWorkHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gwh_release(GatedWorkHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gwh_invoke(GatedWorkHandler *s, IAsyncActionC *act)
{
    (void)act;
    if (s->entered_ev) SetEvent(s->entered_ev);
    if (s->release_ev) WaitForSingleObject(s->release_ev, 5000);
    return S_OK;
}
static const GatedWorkHandlerVtbl kGwhVtbl = { gwh_qi, gwh_addref, gwh_release, gwh_invoke };

typedef struct CompletedHandlerC CompletedHandlerC;
typedef struct CompletedHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(CompletedHandlerC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(CompletedHandlerC *);
    ULONG   (WINAPI *Release)(CompletedHandlerC *);
    HRESULT (WINAPI *Invoke)(CompletedHandlerC *, void *, int32_t);
} CompletedHandlerVtbl;
struct CompletedHandlerC {
    const CompletedHandlerVtbl *v;
    LONG refs;
    LONG calls;
    int32_t last_status;
    HANDLE done_ev;
};
static HRESULT WINAPI ch_qi(CompletedHandlerC *s, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ch_addref(CompletedHandlerC *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ch_release(CompletedHandlerC *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ch_invoke(CompletedHandlerC *s, void *info, int32_t st)
{
    (void)info;
    s->last_status = st;
    InterlockedIncrement(&s->calls);
    if (s->done_ev) SetEvent(s->done_ev);
    return S_OK;
}
static const CompletedHandlerVtbl kChVtbl = { ch_qi, ch_addref, ch_release, ch_invoke };

static void verify_collection_piids(void *obj, const GUID *expected_iter_iid, const char *label, int expect_has)
{
    IInsp *insp = (IInsp *)obj;
    ULONG cnt = 0;
    GUID *iids = NULL;
    CHECK(insp->v->GetIids(insp, &cnt, &iids) == S_OK && cnt >= 1 && iids != NULL, "%s GetIids", label);
    if (iids) {
        for (ULONG i = 0; i < cnt; i++) {
            CHECK(!IsEqualGUID(&iids[i], &kIID_IInspectable), "%s GetIids must not return IID_IInspectable", label);
        }
        CoTaskMemFree(iids);
    }
    IIterableC *iterable = NULL;
    CHECK(insp->v->QueryInterface(insp, expected_iter_iid, (void **)&iterable) == S_OK && iterable != NULL,
          "%s QI(IIterable)", label);
    if (iterable) {
        IIteratorC *it = NULL;
        CHECK(iterable->v->First(iterable, (void **)&it) == S_OK && it != NULL, "%s First()", label);
        if (it) {
            uint8_t has = (uint8_t)(!expect_has);
            CHECK(it->v->get_HasCurrent(it, &has) == S_OK && has == (uint8_t)expect_has, "%s HasCurrent==%d", label, expect_has);
            ULONG icnt = 0; GUID *iiids = NULL;
            CHECK(it->v->base.GetIids(it, &icnt, &iiids) == S_OK && icnt == 1 && iiids &&
                  !IsEqualGUID(&iiids[0], &kIID_IInspectable), "%s Iterator GetIids real PIID", label);
            if (iiids) CoTaskMemFree(iiids);
            it->v->base.Release(it);
        }
        iterable->v->base.Release(iterable);
    }
}

static void verify_empty_collection_piids(void *obj, const GUID *expected_iter_iid, const char *label)
{
    verify_collection_piids(obj, expected_iter_iid, label, 0);
}

static void test_r2_hardening_and_parity(void)
{
    /* C1: Full 23-slot IXmlDocument on ToastNotificationManager::GetTemplateContent */
    {
        HSTRING tmcls = make_hstr(L"Windows.UI.Notifications.ToastNotificationManager");
        IToastMgr *tm = NULL;
        if (fn_RoGetActivationFactory(tmcls, &kIID_IToastMgrStatics, (void **)&tm) == S_OK && tm) {
            void *raw = NULL;
            CHECK(tm->v->GetTemplateContent(tm, 0, &raw) == S_OK && raw != NULL, "C1 GetTemplateContent");
            if (raw) {
                IXmlDocC *xdoc = NULL;
                CHECK(((IInsp *)raw)->v->QueryInterface(raw, &kIID_IXmlDocument, (void **)&xdoc) == S_OK && xdoc != NULL,
                      "C1 QI IXmlDocument");
                if (xdoc) {
                    void *dt = (void *)0x1, *de = (void *)0x1, *els = (void *)0x1, *el = (void *)0x1;
                    HSTRING uri = NULL;
                    HSTRING tag = make_hstr(L"text");
                    HSTRING id = make_hstr(L"1");
                    CHECK(xdoc->v->get_Doctype(xdoc, &dt) == S_OK && dt == NULL, "C1 get_Doctype");
                    CHECK(xdoc->v->get_DocumentElement(xdoc, &de) == S_OK && de == NULL, "C1 get_DocumentElement");
                    CHECK(xdoc->v->GetElementsByTagName(xdoc, tag, &els) == S_OK && els != NULL, "C1 GetElementsByTagName");
                    if (els) { ((IInsp *)els)->v->Release(els); els = NULL; }
                    CHECK(xdoc->v->GetElementsByTagName(xdoc, (HSTRING)(uintptr_t)0x1000, &els) == E_INVALIDARG, "C1 GetElementsByTagName bad HSTRING");
                    CHECK(xdoc->v->get_DocumentUri(xdoc, &uri) == S_OK && hstr_eq(uri, L""), "C1 get_DocumentUri");
                    CHECK(xdoc->v->GetElementById(xdoc, id, &el) == S_OK && el == NULL, "C1 GetElementById");
                    CHECK(xdoc->v->get_Doctype(xdoc, NULL) == E_POINTER, "C1 get_Doctype NULL");
                    if (uri) fn_WindowsDeleteString(uri);
                    fn_WindowsDeleteString(tag);
                    fn_WindowsDeleteString(id);
                    xdoc->v->base.Release(xdoc);
                }
                ((IInsp *)raw)->v->Release(raw);
            }
            tm->v->base.Release(tm);
        }
        fn_WindowsDeleteString(tmcls);
    }

    /* C2: SpeechRecognitionListConstraint::get_Commands returns full 18-slot IVector<HSTRING> */
    {
        HSTRING scls = make_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognitionListConstraint");
        ISpeechRecListFact *sf = NULL;
        CHECK(fn_RoGetActivationFactory(scls, &kIID_ISpeechRecListFact, (void **)&sf) == S_OK && sf != NULL,
              "C2 ISpeechRecognitionListConstraintFactory");
        if (sf) {
            ISpeechRecList *lc = NULL;
            CHECK(sf->v->Create(sf, NULL, &lc) == S_OK && lc != NULL, "C2 Create");
            if (lc) {
                IVecStr *cmds = NULL;
                CHECK(lc->v->get_Commands(lc, &cmds) == S_OK && cmds != NULL, "C2 get_Commands");
                if (cmds) {
                    IVecStr *vqi = NULL;
                    CHECK(cmds->v->base.QueryInterface(cmds, &kIID_IVector_HSTRING, (void **)&vqi) == S_OK && vqi != NULL,
                          "C2 QI IVector<HSTRING>");
                    if (vqi) vqi->v->base.Release(vqi);

                    HSTRING a = make_hstr(L"alpha");
                    HSTRING b = make_hstr(L"beta");
                    HSTRING g = make_hstr(L"gamma");
                    uint32_t sz = 99;
                    CHECK(cmds->v->get_Size(cmds, &sz) == S_OK && sz == 0, "C2 initial Size==0");
                    CHECK(cmds->v->Append(cmds, a) == S_OK, "C2 Append alpha");
                    CHECK(cmds->v->Append(cmds, g) == S_OK, "C2 Append gamma");
                    CHECK(cmds->v->InsertAt(cmds, 1, b) == S_OK, "C2 InsertAt(1, beta)");
                    CHECK(cmds->v->get_Size(cmds, &sz) == S_OK && sz == 3, "C2 Size==3");
                    HSTRING got = NULL;
                    CHECK(cmds->v->GetAt(cmds, 1, &got) == S_OK && hstr_eq(got, L"beta"), "C2 GetAt(1)==beta");
                    if (got) fn_WindowsDeleteString(got);
                    CHECK(cmds->v->SetAt(cmds, 1, g) == S_OK, "C2 SetAt(1, gamma)");
                    uint32_t idx = 99; uint8_t found = 0;
                    CHECK(cmds->v->IndexOf(cmds, g, &idx, &found) == S_OK && found == 1 && idx == 1, "C2 IndexOf");
                    IVecViewStr *vw = NULL;
                    CHECK(cmds->v->GetView(cmds, &vw) == S_OK && vw != NULL, "C2 GetView");
                    if (vw) {
                        uint32_t vsz = 0;
                        CHECK(vw->v->get_Size(vw, &vsz) == S_OK && vsz == 3, "C2 GetView Size==3");
                        vw->v->base.Release(vw);
                    }
                    CHECK(cmds->v->RemoveAt(cmds, 0) == S_OK, "C2 RemoveAt(0)");
                    CHECK(cmds->v->RemoveAtEnd(cmds) == S_OK, "C2 RemoveAtEnd");
                    CHECK(cmds->v->get_Size(cmds, &sz) == S_OK && sz == 1, "C2 Size==1");
                    HSTRING rep[2] = { a, b };
                    CHECK(cmds->v->ReplaceAll(cmds, 2, rep) == S_OK, "C2 ReplaceAll");
                    CHECK(cmds->v->get_Size(cmds, &sz) == S_OK && sz == 2, "C2 Size==2 after ReplaceAll");
                    CHECK(cmds->v->Clear(cmds) == S_OK, "C2 Clear");
                    CHECK(cmds->v->get_Size(cmds, &sz) == S_OK && sz == 0, "C2 Size==0 after Clear");
                    fn_WindowsDeleteString(a); fn_WindowsDeleteString(b); fn_WindowsDeleteString(g);
                    cmds->v->base.Release(cmds);
                }
                lc->v->base.Release(lc);
            }
            sf->v->base.Release(sf);
        }
        fn_WindowsDeleteString(scls);
    }

    /* C3 / M3: CompletedAsyncAction + CompletedAsyncOp single-assignment, GetResults while Started, no deadlock */
    {
        HSTRING tpcls = make_hstr(L"Windows.System.Threading.ThreadPool");
        IThreadPool *tp = NULL;
        if (fn_RoGetActivationFactory(tpcls, &kIID_IThreadPoolStatics, (void **)&tp) == S_OK && tp) {
            GatedWorkHandler gwh;
            gwh.v = &kGwhVtbl;
            gwh.refs = 1;
            gwh.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            gwh.release_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

            CompletedHandlerC ch1, ch2;
            ch1.v = &kChVtbl; ch1.refs = 1; ch1.calls = 0; ch1.last_status = -1;
            ch1.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            ch2.v = &kChVtbl; ch2.refs = 1; ch2.calls = 0; ch2.last_status = -1;
            ch2.done_ev = NULL;

            IAsyncActionC *act = NULL;
            CHECK(tp->v->RunAsync(tp, &gwh, &act) == S_OK && act != NULL, "C3 RunAsync gated");
            if (act) {
                CHECK(WaitForSingleObject(gwh.entered_ev, 5000) == WAIT_OBJECT_0, "C3 worker entered");
                /* While Started, GetResults MUST return E_ILLEGAL_METHOD_CALL (0x8000000E) */
                CHECK(act->v->GetResults(act) == (HRESULT)0x8000000E, "C3 GetResults while Started");
                /* First put_Completed succeeds; second MUST return E_ILLEGAL_DELEGATE_ASSIGNMENT (0x80000018) */
                CHECK(act->v->put_Completed(act, &ch1) == S_OK, "C3 put_Completed #1");
                CHECK(act->v->put_Completed(act, &ch2) == (HRESULT)0x80000018, "C3 put_Completed #2 rejected");
                void *got_h = NULL;
                CHECK(act->v->get_Completed(act, &got_h) == S_OK && got_h == (void *)&ch1, "C3 get_Completed");
                if (got_h) ((CompletedHandlerC *)got_h)->v->Release((CompletedHandlerC *)got_h);

                SetEvent(gwh.release_ev);
                CHECK(WaitForSingleObject(ch1.done_ev, 5000) == WAIT_OBJECT_0, "C3 Completed callback fired");
                CHECK(ch1.calls == 1 && ch1.last_status == 1, "C3 Completed calls==1 status==Completed");
                CHECK(act->v->GetResults(act) == S_OK, "C3 GetResults after Completed");
                act->v->base.Release(act);
            }
            CloseHandle(ch1.done_ev);
            CloseHandle(gwh.entered_ev);
            CloseHandle(gwh.release_ev);
            tp->v->base.Release(tp);
        }
        fn_WindowsDeleteString(tpcls);

        /* M3: CompletedAsyncOp<int32_t> single-assignment & immediate callback */
        HSTRING rcls = make_hstr(L"Windows.Devices.Radios.Radio");
        IRadioStatics *rs = NULL;
        if (fn_RoGetActivationFactory(rcls, &kIID_IRadioStatics, (void **)&rs) == S_OK && rs) {
            IAsyncOpI32 *op = NULL;
            if (rs->v->RequestAccessAsync(rs, &op) == S_OK && op) {
                CompletedHandlerC ch1, ch2;
                ch1.v = &kChVtbl; ch1.refs = 1; ch1.calls = 0; ch1.last_status = -1; ch1.done_ev = NULL;
                ch2.v = &kChVtbl; ch2.refs = 1; ch2.calls = 0; ch2.last_status = -1; ch2.done_ev = NULL;
                CHECK(op->v->put_Completed(op, &ch1) == S_OK && ch1.calls == 1 && ch1.last_status == 1,
                      "M3 CompletedAsyncOp put_Completed #1");
                CHECK(op->v->put_Completed(op, &ch2) == (HRESULT)0x80000018 && ch2.calls == 0,
                      "M3 CompletedAsyncOp put_Completed #2 rejected");
                op->v->base.Release(op);
            }
            rs->v->base.Release(rs);
        }
        fn_WindowsDeleteString(rcls);
    }

    /* H1: Invalid non-NULL HSTRING pointers return E_INVALIDARG cleanly without faulting */
    {
        HSTRING bad_hs = (HSTRING)(uintptr_t)0x1000;
        HMODULE wt = LoadLibraryA("wintypes.dll");
        if (wt) {
            pfn_DllGetActivationFactory gaft = (pfn_DllGetActivationFactory)GetProcAddress(wt, "DllGetActivationFactory");
            void *out = NULL;
            CHECK(gaft && gaft(bad_hs, &out) == E_INVALIDARG && out == NULL, "H1 DllGetActivationFactory bad HSTRING");
        }
        HSTRING aicls = make_hstr(L"Windows.Foundation.Metadata.ApiInformation");
        IApiInfo *ai = NULL;
        if (fn_RoGetActivationFactory(aicls, &kIID_IApiInfoStatics, (void **)&ai) == S_OK && ai) {
            uint8_t yes = 1;
            CHECK(ai->v->IsTypePresent(ai, bad_hs, &yes) == E_INVALIDARG, "H1 ApiInformation bad HSTRING");
            ai->v->base.Release(ai);
        }
        fn_WindowsDeleteString(aicls);

        HSTRING lcls = make_hstr(L"Windows.Globalization.Language");
        ILangStatics *ls = NULL;
        if (fn_RoGetActivationFactory(lcls, &kIID_ILangStatics, (void **)&ls) == S_OK && ls) {
            uint8_t wf = 1;
            CHECK(ls->v->IsWellFormed(ls, bad_hs, &wf) == E_INVALIDARG, "H1 Language::IsWellFormed bad HSTRING");
            ls->v->base.Release(ls);
        }
        fn_WindowsDeleteString(lcls);

        HSTRING cbcls = make_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        ICryptoBuf *cb = NULL;
        if (fn_RoGetActivationFactory(cbcls, &kIID_ICryptoBufStatics, (void **)&cb) == S_OK && cb) {
            IBuf *b = NULL;
            CHECK(cb->v->DecodeFromHexString(cb, bad_hs, &b) == E_INVALIDARG && b == NULL,
                  "H1 CryptographicBuffer::DecodeFromHexString bad HSTRING");
            cb->v->base.Release(cb);
        }
        fn_WindowsDeleteString(cbcls);
    }

    /* H2: Guest COM pointers with unmapped vptr return E_INVALIDARG cleanly without faulting */
    {
        struct { void *vptr; } bad_com = { (void *)(uintptr_t)0x1000 };
        HSTRING tpcls = make_hstr(L"Windows.System.Threading.ThreadPool");
        IThreadPool *tp = NULL;
        if (fn_RoGetActivationFactory(tpcls, &kIID_IThreadPoolStatics, (void **)&tp) == S_OK && tp) {
            IAsyncActionC *act = NULL;
            CHECK(tp->v->RunAsync(tp, &bad_com, &act) == E_INVALIDARG && act == NULL, "H2 ThreadPool bad vptr");
            tp->v->base.Release(tp);
        }
        fn_WindowsDeleteString(tpcls);

        HSTRING cbcls = make_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        ICryptoBuf *cb = NULL;
        if (fn_RoGetActivationFactory(cbcls, &kIID_ICryptoBufStatics, (void **)&cb) == S_OK && cb) {
            uint8_t eq = 1;
            CHECK(cb->v->Compare(cb, (IBuf *)&bad_com, (IBuf *)&bad_com, &eq) == E_INVALIDARG, "H2 CryptographicBuffer::Compare bad vptr");
            cb->v->base.Release(cb);
        }
        fn_WindowsDeleteString(cbcls);

        HSTRING tncls = make_hstr(L"Windows.UI.Notifications.ToastNotification");
        IToastFact *tf = NULL;
        if (fn_RoGetActivationFactory(tncls, &kIID_IToastFactory, (void **)&tf) == S_OK && tf) {
            void *toast = NULL;
            CHECK(tf->v->CreateToastNotification(tf, &bad_com, &toast) == E_INVALIDARG && toast == NULL,
                  "H2 CreateToastNotification bad vptr");
            tf->v->base.Release(tf);
        }
        fn_WindowsDeleteString(tncls);
    }

    /* H3 / L2: DataWriter out-ptr E_POINTER before RO_E_CLOSED + H1 bad HSTRING */
    {
        HSTRING dwcls = make_hstr(L"Windows.Storage.Streams.DataWriter");
        void *insp = NULL;
        if (fn_RoActivateInstance(dwcls, &insp) == S_OK && insp) {
            IDataWriterC *dw = NULL;
            IClosableC *cl = NULL;
            if (((IInsp *)insp)->v->QueryInterface(insp, &kIID_IDataWriter, (void **)&dw) == S_OK && dw &&
                ((IInsp *)insp)->v->QueryInterface(insp, &kIID_IClosable, (void **)&cl) == S_OK && cl) {
                uint32_t cu = 0;
                CHECK(dw->v->WriteString(dw, (HSTRING)(uintptr_t)0x1000, &cu) == E_INVALIDARG, "H1 DataWriter bad HSTRING");
                CHECK(cl->v->Close(cl) == S_OK, "L2 DataWriter Close");
                HSTRING hi = make_hstr(L"hi");
                CHECK(dw->v->WriteString(dw, hi, NULL) == E_POINTER, "L2 DataWriter::WriteString NULL after Close");
                CHECK(dw->v->MeasureString(dw, hi, NULL) == E_POINTER, "L2 DataWriter::MeasureString NULL after Close");
                CHECK(dw->v->WriteString(dw, hi, &cu) == (HRESULT)0x80000013, "H3 DataWriter::WriteString RO_E_CLOSED");
                fn_WindowsDeleteString(hi);
            }
            if (cl) cl->v->base.Release(cl);
            if (dw) dw->v->base.Release(dw);
            ((IInsp *)insp)->v->Release(insp);
        }
        fn_WindowsDeleteString(dwcls);
    }

    /* H4 / L2: JsonObject cycle depth guard + bad COM ptr + IJsonValue NULL E_POINTER */
    {
        HSTRING jocls = make_hstr(L"Windows.Data.Json.JsonObject");
        void *joinsp = NULL;
        if (fn_RoActivateInstance(jocls, &joinsp) == S_OK && joinsp) {
            IJsonObj *jo = NULL;
            IJsonVal *jv = NULL;
            if (((IInsp *)joinsp)->v->QueryInterface(joinsp, &kIID_IJsonObject, (void **)&jo) == S_OK && jo &&
                ((IInsp *)joinsp)->v->QueryInterface(joinsp, &kIID_IJsonValue, (void **)&jv) == S_OK && jv) {
                CHECK(jv->v->GetNumber(jv, NULL) == E_POINTER, "L2 JsonObject::GetNumber(NULL) E_POINTER");
                CHECK(jv->v->GetBoolean(jv, NULL) == E_POINTER, "L2 JsonObject::GetBoolean(NULL) E_POINTER");
                HSTRING self_k = make_hstr(L"self");
                struct { void *vptr; } bad_jv = { (void *)(uintptr_t)0x1000 };
                CHECK(jo->v->SetNamedValue(jo, self_k, (IJsonVal *)&bad_jv) == E_INVALIDARG, "H2 JsonObject bad vptr");
                CHECK(jo->v->SetNamedValue(jo, self_k, jv) == S_OK, "H4 JsonObject self-cycle insert");
                HSTRING out = NULL;
                CHECK(jv->v->Stringify(jv, &out) == E_FAIL && out == NULL, "H4 JsonObject cycle Stringify returns E_FAIL");
                CHECK(jo->v->SetNamedValue(jo, self_k, NULL) == S_OK, "H4 JsonObject break cycle");
                fn_WindowsDeleteString(self_k);
            }
            if (jv) jv->v->base.Release(jv);
            if (jo) jo->v->base.Release(jo);
            ((IInsp *)joinsp)->v->Release(joinsp);
        }
        fn_WindowsDeleteString(jocls);

        HSTRING jacls = make_hstr(L"Windows.Data.Json.JsonArray");
        void *jainsp = NULL;
        if (fn_RoActivateInstance(jacls, &jainsp) == S_OK && jainsp) {
            IJsonVal *jv = NULL;
            if (((IInsp *)jainsp)->v->QueryInterface(jainsp, &kIID_IJsonValue, (void **)&jv) == S_OK && jv) {
                CHECK(jv->v->GetNumber(jv, NULL) == E_POINTER, "L2 JsonArray::GetNumber(NULL) E_POINTER");
                jv->v->base.Release(jv);
            }
            ((IInsp *)jainsp)->v->Release(jainsp);
        }
        fn_WindowsDeleteString(jacls);
    }

    /* M1: Enum parity — Geolocator::LocationStatus == 5 (NotAvailable), UserConsentVerifier == 1 (DeviceNotPresent) */
    {
        HSTRING gcls = make_hstr(L"Windows.Devices.Geolocation.Geolocator");
        void *ginsp = NULL;
        if (fn_RoActivateInstance(gcls, &ginsp) == S_OK && ginsp) {
            IGeolocatorC *gl = NULL;
            if (((IInsp *)ginsp)->v->QueryInterface(ginsp, &kIID_IGeolocator, (void **)&gl) == S_OK && gl) {
                int32_t st = -1;
                CHECK(gl->v->get_LocationStatus(gl, &st) == S_OK && st == 5, "M1 Geolocator LocationStatus==5");
                gl->v->base.Release(gl);
            }
            ((IInsp *)ginsp)->v->Release(ginsp);
        }
        fn_WindowsDeleteString(gcls);

        HSTRING ucls = make_hstr(L"Windows.Security.Credentials.UI.UserConsentVerifier");
        IUserConsentC *uc = NULL;
        if (fn_RoGetActivationFactory(ucls, &kIID_IUserConsentStatics, (void **)&uc) == S_OK && uc) {
            HSTRING msg = make_hstr(L"verify");
            IAsyncOpI32 *op = NULL;
            CHECK(uc->v->RequestVerificationAsync(uc, msg, &op) == S_OK && op != NULL, "M1 RequestVerificationAsync");
            if (op) {
                int32_t res = -1;
                CHECK(op->v->GetResults(op, &res) == S_OK && res == 1, "M1 UserConsentVerificationResult==1");
                op->v->base.Release(op);
            }
            fn_WindowsDeleteString(msg);
            uc->v->base.Release(uc);
        }
        fn_WindowsDeleteString(ucls);
    }

    /* M2: EmptyVectorView & EmptyIterable real PIIDs (no IID_IInspectable in GetIids) */
    {
        HSTRING civcls = make_hstr(L"Windows.UI.ViewManagement.Core.CoreInputView");
        ICoreInputViewStat *civs = NULL;
        if (fn_RoGetActivationFactory(civcls, &kIID_ICoreInputViewStat, (void **)&civs) == S_OK && civs) {
            ICoreInputViewC *civ = NULL;
            if (civs->v->GetForCurrentView(civs, &civ) == S_OK && civ) {
                void *occl = NULL;
                CHECK(civ->v->GetCoreInputViewOcclusions(civ, &occl) == S_OK && occl != NULL, "M2 CoreInputViewOcclusions");
                if (occl) {
                    verify_empty_collection_piids(occl, &kIID_IIterable_CoreOccl, "M2 CoreInputViewOcclusions");
                    ((IInsp *)occl)->v->Release(occl);
                }
                civ->v->base.Release(civ);
            }
            civs->v->base.Release(civs);
        }
        fn_WindowsDeleteString(civcls);

        HSTRING pmcls = make_hstr(L"Windows.Management.Deployment.PackageManager");
        void *pminsp = NULL;
        if (fn_RoActivateInstance(pmcls, &pminsp) == S_OK && pminsp) {
            IPackageMgrC *pm = NULL;
            if (((IInsp *)pminsp)->v->QueryInterface(pminsp, &kIID_IPackageManager, (void **)&pm) == S_OK && pm) {
                void *pkgs = NULL;
                CHECK(pm->v->FindPackages(pm, &pkgs) == S_OK && pkgs != NULL, "M2 PackageManager::FindPackages");
                if (pkgs) {
                    verify_collection_piids(pkgs, &kIID_IIterable_Package, "M2 FindPackages", 1);
                    ((IInsp *)pkgs)->v->Release(pkgs);
                }
                pm->v->base.Release(pm);
            }
            ((IInsp *)pminsp)->v->Release(pminsp);
        }
        fn_WindowsDeleteString(pmcls);

        HSTRING rcls = make_hstr(L"Windows.Devices.Radios.Radio");
        IRadioStatics *rs = NULL;
        if (fn_RoGetActivationFactory(rcls, &kIID_IRadioStatics, (void **)&rs) == S_OK && rs) {
            IAsyncOpPtr *op = NULL;
            if (rs->v->GetRadiosAsync(rs, &op) == S_OK && op) {
                void *radios = NULL;
                CHECK(op->v->GetResults(op, &radios) == S_OK && radios != NULL, "M2 GetRadiosAsync");
                if (radios) {
                    verify_empty_collection_piids(radios, &kIID_IIterable_Radio, "M2 GetRadios");
                    ((IInsp *)radios)->v->Release(radios);
                }
                op->v->base.Release(op);
            }
            rs->v->base.Release(rs);
        }
        fn_WindowsDeleteString(rcls);

        HSTRING ihcls = make_hstr(L"Windows.Security.Isolation.IsolatedWindowsEnvironmentHost");
        IIsoHostStat *ih = NULL;
        if (fn_RoGetActivationFactory(ihcls, &kIID_IIsoHostStatics, (void **)&ih) == S_OK && ih) {
            void *errs = NULL;
            CHECK(ih->v->get_HostErrors(ih, &errs) == S_OK && errs != NULL, "M2 IsolatedWindowsEnvironmentHost::HostErrors");
            if (errs) {
                verify_empty_collection_piids(errs, &kIID_IIterable_IsoHost, "M2 HostErrors");
                ((IInsp *)errs)->v->Release(errs);
            }
            ih->v->base.Release(ih);
        }
        fn_WindowsDeleteString(ihcls);
    }

    /* L3: MediaPlayer::put_Volume(NaN) returns E_INVALIDARG */
    {
        HSTRING mpcls = make_hstr(L"Windows.Media.Playback.MediaPlayer");
        void *mpinsp = NULL;
        if (fn_RoActivateInstance(mpcls, &mpinsp) == S_OK && mpinsp) {
            IMediaPlayerC *mp = NULL;
            if (((IInsp *)mpinsp)->v->QueryInterface(mpinsp, &kIID_IMediaPlayer, (void **)&mp) == S_OK && mp) {
                double nan_val = strtod("nan", NULL);
                CHECK(mp->v->put_Volume(mp, nan_val) == E_INVALIDARG, "L3 MediaPlayer::put_Volume(NaN) E_INVALIDARG");
                CHECK(mp->v->put_Volume(mp, 0.5) == S_OK, "L3 MediaPlayer::put_Volume(0.5) S_OK");
                mp->v->base.Release(mp);
            }
            ((IInsp *)mpinsp)->v->Release(mpinsp);
        }
        fn_WindowsDeleteString(mpcls);
    }
}

int main(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibraryA(combase.dll)");
    if (!combase) return 1;

    fn_RoInitialize              = (pfn_RoInitialize)GetProcAddress(combase, "RoInitialize");
    fn_RoUninitialize            = (pfn_RoUninitialize)GetProcAddress(combase, "RoUninitialize");
    fn_RoGetActivationFactory    = (pfn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    fn_RoActivateInstance        = (pfn_RoActivateInstance)GetProcAddress(combase, "RoActivateInstance");
    fn_WindowsCreateString       = (pfn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    fn_WindowsDeleteString       = (pfn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    fn_WindowsGetStringRawBuffer = (pfn_WindowsGetStringRawBuffer)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(fn_RoInitialize && fn_RoGetActivationFactory && fn_RoActivateInstance && fn_WindowsCreateString, "combase exports");

    HRESULT hr = fn_RoInitialize(1 /* RO_INIT_MULTITHREADED */);
    CHECK(hr == S_OK || hr == S_FALSE, "RoInitialize hr=0x%08lx", (unsigned long)hr);

    test_all_57_activation_and_dlls();
    test_api_information();
    test_property_value();
    test_data_writer();
    test_cryptographic_buffer();
    test_globalization_graphics_appmodel();
    test_threadpool_toast_json_color_radio();
    test_r2_hardening_and_parity();

    if (fn_RoUninitialize) fn_RoUninitialize();

    if (g_fails == 0) {
        printf("WINRT_CLASSES_CLOSURE_488 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "WINRT_CLASSES_CLOSURE_488 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
