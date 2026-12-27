/*
 * Canonical internal MMDevAPI / WASAPI COM interfaces, structs, IIDs, and constants.
 *
 * Shared by src/audio.cpp, src/mmdevapi.cpp, src/winmm_int.h, src/winmm_wave.cpp,
 * src/winmm_midi.cpp, src/dsound_internal.h, src/xaudio2_internal.h, src/mfsinks.cpp,
 * and src/mfsession.cpp so every audio and Media Foundation subsystem compiles against
 * one ABI-checked definition instead of hand-rolled partial copies.
 *
 * All interfaces live in namespace tt_wasapi (external linkage — never an anonymous namespace,
 * because Titania invokes callback/server interfaces implemented in other translation units or
 * by Windows applications; CLAUDE.md). Single inheritance without virtual destructors matches
 * the Windows COM vtable layout on both x86-64 and i386.
 */
#pragma once
#include "com.h"
#include <stddef.h>
#include <type_traits>

namespace tt_wasapi {

/* ------------------------------------------------------------------ ABI-checked structures */

#pragma pack(push, 1)
struct WAVEFORMATEX {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
};
struct WAVEFORMATEXTENSIBLE {
    WAVEFORMATEX Format;
    WORD wValidBitsPerSample;
    DWORD dwChannelMask;
    GUID SubFormat;
};
#pragma pack(pop)

static_assert(sizeof(WAVEFORMATEX) == 18);
static_assert(offsetof(WAVEFORMATEX, wFormatTag) == 0 &&
              offsetof(WAVEFORMATEX, nChannels) == 2 &&
              offsetof(WAVEFORMATEX, nSamplesPerSec) == 4 &&
              offsetof(WAVEFORMATEX, nAvgBytesPerSec) == 8 &&
              offsetof(WAVEFORMATEX, nBlockAlign) == 12 &&
              offsetof(WAVEFORMATEX, wBitsPerSample) == 14 &&
              offsetof(WAVEFORMATEX, cbSize) == 16);

static_assert(sizeof(WAVEFORMATEXTENSIBLE) == 40);
static_assert(offsetof(WAVEFORMATEXTENSIBLE, Format) == 0 &&
              offsetof(WAVEFORMATEXTENSIBLE, wValidBitsPerSample) == 18 &&
              offsetof(WAVEFORMATEXTENSIBLE, dwChannelMask) == 20 &&
              offsetof(WAVEFORMATEXTENSIBLE, SubFormat) == 24);

struct AUDIO_VOLUME_NOTIFICATION_DATA {
    GUID guidEventContext;
    BOOL bMuted;
    float fMasterVolume;
    UINT nChannels;
    float afChannelVolumes[1];
};
static_assert(sizeof(AUDIO_VOLUME_NOTIFICATION_DATA) == 32);
static_assert(offsetof(AUDIO_VOLUME_NOTIFICATION_DATA, guidEventContext) == 0 &&
              offsetof(AUDIO_VOLUME_NOTIFICATION_DATA, bMuted) == 16 &&
              offsetof(AUDIO_VOLUME_NOTIFICATION_DATA, fMasterVolume) == 20 &&
              offsetof(AUDIO_VOLUME_NOTIFICATION_DATA, nChannels) == 24 &&
              offsetof(AUDIO_VOLUME_NOTIFICATION_DATA, afChannelVolumes) == 28);

struct AudioClientProperties {
    UINT32 cbSize;
    BOOL bIsOffload;
    int eCategory;
    UINT32 Options;
};
static_assert(sizeof(AudioClientProperties) == 16);
static_assert(offsetof(AudioClientProperties, cbSize) == 0 &&
              offsetof(AudioClientProperties, bIsOffload) == 4 &&
              offsetof(AudioClientProperties, eCategory) == 8 &&
              offsetof(AudioClientProperties, Options) == 12);

static_assert(sizeof(GUID) == 16);
static_assert(sizeof(REFERENCE_TIME) == 8);
static_assert(sizeof(PROPERTYKEY) == 20 && offsetof(PROPERTYKEY, fmtid) == 0 && offsetof(PROPERTYKEY, pid) == 16);
static_assert(sizeof(PROPVARIANT) == (TT_64 ? 24 : 16) && offsetof(PROPVARIANT, vt) == 0);

/* ------------------------------------------------------------------ GUIDs & PROPERTYKEYs */

TT_GUID(CLSID_MMDeviceEnumerator, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IMMDevice, 0xD666063F, 0x1587, 0x4E43, 0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F);
TT_GUID(IID_IMMDeviceCollection, 0x0BD7A1BE, 0x7A1A, 0x44DB, 0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E);
TT_GUID(IID_IMMEndpoint, 0x1BE09788, 0x6894, 0x4089, 0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5);
TT_GUID(IID_IMMNotificationClient, 0x7991EEC9, 0x7E89, 0x4D85, 0x83, 0x90, 0x6C, 0x70, 0x3C, 0xEC, 0x60, 0xC0);
TT_GUID(IID_IMMDeviceActivator, 0x3B0D0EA4, 0xD0A9, 0x4B0E, 0x93, 0x5B, 0x09, 0x51, 0x67, 0x46, 0xFA, 0xC0);
TT_GUID(IID_IPropertyStore, 0x886D8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
TT_GUID(IID_IAudioClient, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioClient2, 0x726778CD, 0xF60A, 0x4EDA, 0x82, 0xDE, 0xE4, 0x76, 0x10, 0xCD, 0x78, 0xAA);
TT_GUID(IID_IAudioClient3, 0x7ED4EE07, 0x8E67, 0x4CD4, 0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42);
TT_GUID(IID_IAudioRenderClient, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(IID_IAudioCaptureClient, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
TT_GUID(IID_IAudioClock, 0xCD63314F, 0x3FBA, 0x4A1B, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7);
TT_GUID(IID_IAudioClock2, 0x6F49FF73, 0x6727, 0x49AC, 0xA0, 0x08, 0xD9, 0x8C, 0xF5, 0xE7, 0x00, 0x48);
TT_GUID(IID_IAudioClockAdjustment, 0xF6E4C0A0, 0x46D9, 0x4FB8, 0xBE, 0x21, 0x57, 0xA3, 0xEF, 0x2B, 0x62, 0x6C);
TT_GUID(IID_IAudioAmbisonicsControl, 0x28724C91, 0xDF35, 0x4856, 0x9F, 0x76, 0xD6, 0xA2, 0x64, 0x13, 0xF3, 0xDF);
TT_GUID(IID_ISimpleAudioVolume, 0x87CE5498, 0x68D6, 0x44E5, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8);
TT_GUID(IID_IAudioStreamVolume, 0x93014887, 0x242D, 0x4068, 0x8A, 0x15, 0xCF, 0x5E, 0x93, 0xB9, 0x0F, 0xE3);
TT_GUID(IID_IChannelAudioVolume, 0x1C158861, 0xB533, 0x4B30, 0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8);
TT_GUID(IID_IAudioSessionEvents, 0x24918ACC, 0x64B3, 0x37C1, 0x8C, 0xA9, 0x74, 0xA6, 0x6E, 0x99, 0x57, 0xA8);
TT_GUID(IID_IAudioSessionControl, 0xF4B1A599, 0x7266, 0x4319, 0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD);
TT_GUID(IID_IAudioSessionControl2, 0xBFB7FF88, 0x7239, 0x4FC9, 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D);
TT_GUID(IID_IAudioSessionManager, 0xBFA971F1, 0x4D5E, 0x40BB, 0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4);
TT_GUID(IID_IAudioSessionManager2, 0x77AA99A0, 0x1BD6, 0x484F, 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F);
TT_GUID(IID_IAudioSessionEnumerator, 0xE2F5BB11, 0x0570, 0x40CA, 0xAC, 0xDD, 0x3A, 0xA0, 0x12, 0x77, 0xDE, 0xE8);
TT_GUID(IID_IAudioEndpointVolume, 0x5CDF2C82, 0x841E, 0x4546, 0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A);
TT_GUID(IID_IAudioEndpointVolumeEx, 0x66E11784, 0xF695, 0x4F28, 0xA5, 0x05, 0xA7, 0x08, 0x00, 0x81, 0xA7, 0x8F);
TT_GUID(IID_IAudioMeterInformation, 0xC02216F6, 0x8C67, 0x4B5B, 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64);
TT_GUID(IID_IAudioFormatEnumerator, 0xDCDAA858, 0x895A, 0x4A22, 0xA5, 0xEB, 0x67, 0xBD, 0xA5, 0x06, 0x09, 0x6D);
TT_GUID(IID_ISpatialAudioClient, 0xBBF8E066, 0xAAAA, 0x49BE, 0x9A, 0x4D, 0xFD, 0x2A, 0x85, 0x8E, 0xA2, 0x7F);
TT_GUID(IID_ISpatialAudioClient2, 0xCAABE452, 0xA66A, 0x4BEE, 0xA9, 0x3E, 0xE3, 0x20, 0x46, 0x3F, 0x6A, 0x53);
TT_GUID(IID_ISpatialAudioObjectBase, 0xCCE0B8F2, 0x8D4D, 0x4EFB, 0xA8, 0xCF, 0x3D, 0x6E, 0xCF, 0x1C, 0x30, 0xE0);
TT_GUID(IID_ISpatialAudioObject, 0xDDE28967, 0x521B, 0x46E5, 0x8F, 0x00, 0xBD, 0x6F, 0x2B, 0xC8, 0xAB, 0x1D);
TT_GUID(IID_ISpatialAudioObjectRenderStreamNotify, 0xDDDF83E6, 0x68D7, 0x4C70, 0x88, 0x3F, 0xA1, 0x83, 0x6A, 0xFB, 0x4A, 0x50);
TT_GUID(IID_ISpatialAudioObjectRenderStreamBase, 0xFEAAF403, 0xC1D8, 0x450D, 0xAA, 0x05, 0xE0, 0xCC, 0xEE, 0x75, 0x02, 0xA8);
TT_GUID(IID_ISpatialAudioObjectRenderStream, 0xBAB5F473, 0xB423, 0x477B, 0x85, 0xF5, 0xB5, 0xA3, 0x32, 0xA0, 0x41, 0x53);

TT_GUID(KSDATAFORMAT_SUBTYPE_PCM, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);

TT_GUID(FMTID_Device, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
TT_GUID(FMTID_DeviceInterface, 0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22);
TT_GUID(FMTID_DeviceContainer, 0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C);
TT_GUID(FMTID_DeviceInstance, 0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57);
TT_GUID(FMTID_AudioEndpoint, 0x1DA5D803, 0xD492, 0x4EDD, 0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E);
TT_GUID(FMTID_AudioEngine, 0xF19F064D, 0x082C, 0x4E27, 0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C);
TT_GUID(FMTID_AudioEngineOEM, 0xE4870E26, 0x3CC5, 0x4CD2, 0xBA, 0x46, 0xCA, 0x0A, 0x9A, 0x70, 0xED, 0x04);

inline constexpr PROPERTYKEY PKEY_Device_FriendlyName = { FMTID_Device, 14 };
inline constexpr PROPERTYKEY PKEY_Device_DeviceDesc = { FMTID_Device, 2 };
inline constexpr PROPERTYKEY PKEY_Device_EnumeratorName = { FMTID_Device, 24 };
inline constexpr PROPERTYKEY PKEY_Device_ContainerId = { FMTID_DeviceContainer, 2 };
inline constexpr PROPERTYKEY PKEY_Device_InstanceId = { FMTID_DeviceInstance, 256 };
inline constexpr PROPERTYKEY PKEY_DeviceInterface_FriendlyName = { FMTID_DeviceInterface, 2 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_FormFactor = { FMTID_AudioEndpoint, 0 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_Association = { FMTID_AudioEndpoint, 2 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_PhysicalSpeakers = { FMTID_AudioEndpoint, 3 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_GUID = { FMTID_AudioEndpoint, 4 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_FullRangeSpeakers = { FMTID_AudioEndpoint, 6 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_Supports_EventDriven_Mode = { FMTID_AudioEndpoint, 7 };
inline constexpr PROPERTYKEY PKEY_AudioEndpoint_JackSubType = { FMTID_AudioEndpoint, 8 };
inline constexpr PROPERTYKEY PKEY_AudioEngine_DeviceFormat = { FMTID_AudioEngine, 0 };
inline constexpr PROPERTYKEY PKEY_AudioEngine_OEMFormat = { FMTID_AudioEngineOEM, 3 };

/* ------------------------------------------------------------------ HRESULTs & flags */

inline constexpr HRESULT AUDCLNT_E_NOT_INITIALIZED = (HRESULT)0x88890001;
inline constexpr HRESULT AUDCLNT_E_ALREADY_INITIALIZED = (HRESULT)0x88890002;
inline constexpr HRESULT AUDCLNT_E_WRONG_ENDPOINT_TYPE = (HRESULT)0x88890003;
inline constexpr HRESULT AUDCLNT_E_DEVICE_INVALIDATED = (HRESULT)0x88890004;
inline constexpr HRESULT AUDCLNT_E_NOT_STOPPED = (HRESULT)0x88890005;
inline constexpr HRESULT AUDCLNT_E_BUFFER_TOO_LARGE = (HRESULT)0x88890006;
inline constexpr HRESULT AUDCLNT_E_OUT_OF_ORDER = (HRESULT)0x88890007;
inline constexpr HRESULT AUDCLNT_E_UNSUPPORTED_FORMAT = (HRESULT)0x88890008;
inline constexpr HRESULT AUDCLNT_E_INVALID_SIZE = (HRESULT)0x88890009;
inline constexpr HRESULT AUDCLNT_E_BUFFER_OPERATION_PENDING = (HRESULT)0x8889000B;
inline constexpr HRESULT AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED = (HRESULT)0x88890011;
inline constexpr HRESULT AUDCLNT_E_EVENTHANDLE_NOT_SET = (HRESULT)0x88890014;
inline constexpr HRESULT AUDCLNT_E_BUFFER_SIZE_ERROR = (HRESULT)0x88890016;
inline constexpr HRESULT AUDCLNT_E_INVALID_DEVICE_PERIOD = (HRESULT)0x88890020;
inline constexpr HRESULT AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE = (HRESULT)0x88890022;
inline constexpr HRESULT AUDCLNT_S_BUFFER_EMPTY = (HRESULT)0x08890001;
inline constexpr HRESULT SPTLAUDCLNT_E_DESTROYED = (HRESULT)0x88890100;
inline constexpr HRESULT SPTLAUDCLNT_E_OUT_OF_ORDER = (HRESULT)0x88890101;
inline constexpr HRESULT SPTLAUDCLNT_E_RESOURCES_INVALIDATED = (HRESULT)0x88890102;
inline constexpr HRESULT SPTLAUDCLNT_E_NO_MORE_OBJECTS = (HRESULT)0x88890103;
inline constexpr HRESULT SPTLAUDCLNT_E_PROPERTY_NOT_SUPPORTED = (HRESULT)0x88890104;
inline constexpr HRESULT SPTLAUDCLNT_E_ERRORS_IN_OBJECT_CALLS = (HRESULT)0x88890105;
inline constexpr HRESULT SPTLAUDCLNT_E_METADATA_FORMAT_NOT_SUPPORTED = (HRESULT)0x88890106;
inline constexpr HRESULT SPTLAUDCLNT_E_STREAM_NOT_AVAILABLE = (HRESULT)0x88890107;
inline constexpr HRESULT SPTLAUDCLNT_E_INVALID_LICENSE = (HRESULT)0x88890108;
inline constexpr HRESULT SPTLAUDCLNT_E_STREAM_NOT_STOPPED = (HRESULT)0x8889010A;
inline constexpr HRESULT SPTLAUDCLNT_E_STATIC_OBJECT_NOT_AVAILABLE = (HRESULT)0x8889010B;
inline constexpr HRESULT SPTLAUDCLNT_E_OBJECT_ALREADY_ACTIVE = (HRESULT)0x8889010C;
inline constexpr HRESULT SPTLAUDCLNT_E_INTERNAL = (HRESULT)0x8889010D;

enum AudioObjectType : UINT32 {
    AudioObjectType_None             = 0x00000000,
    AudioObjectType_Dynamic          = 0x00000001,
    AudioObjectType_FrontLeft        = 0x00000002,
    AudioObjectType_FrontRight       = 0x00000004,
    AudioObjectType_FrontCenter      = 0x00000008,
    AudioObjectType_LowFrequency     = 0x00000010,
    AudioObjectType_SideLeft         = 0x00000020,
    AudioObjectType_SideRight        = 0x00000040,
    AudioObjectType_BackLeft         = 0x00000080,
    AudioObjectType_BackRight        = 0x00000100,
    AudioObjectType_TopFrontLeft     = 0x00000200,
    AudioObjectType_TopFrontRight    = 0x00000400,
    AudioObjectType_TopBackLeft      = 0x00000800,
    AudioObjectType_TopBackRight     = 0x00001000,
    AudioObjectType_BottomFrontLeft  = 0x00002000,
    AudioObjectType_BottomFrontRight = 0x00004000,
    AudioObjectType_BottomBackLeft   = 0x00008000,
    AudioObjectType_BottomBackRight  = 0x00010000,
    AudioObjectType_BackCenter       = 0x00020000,
    AudioObjectType_AllStatic        = 0x0003FFFE,
};

enum { eRender = 0, eCapture = 1, eAll = 2 };
enum { eConsole = 0, eMultimedia = 1, eCommunications = 2 };
enum : DWORD {
    DEVICE_STATE_ACTIVE = 1,
    DEVICE_STATE_DISABLED = 2,
    DEVICE_STATE_NOTPRESENT = 4,
    DEVICE_STATE_UNPLUGGED = 8,
    DEVICE_STATEMASK_ALL = 15,
};
enum { AudioSessionStateInactive = 0, AudioSessionStateActive = 1, AudioSessionStateExpired = 2 };

inline constexpr int AUDCLNT_SHAREMODE_SHARED = 0;
inline constexpr int AUDCLNT_SHAREMODE_EXCLUSIVE = 1;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_CROSSPROCESS = 0x00010000;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_EVENTCALLBACK = 0x00040000;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_NOPERSIST = 0x00080000;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_RATEADJUST = 0x00100000;
inline constexpr DWORD AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM = 0x80000000;
inline constexpr DWORD AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY = 0x1;
inline constexpr DWORD AUDCLNT_BUFFERFLAGS_SILENT = 0x2;
inline constexpr DWORD AUDCLNT_BUFFERFLAGS_TIMESTAMP_ERROR = 0x4;

/* ------------------------------------------------------------------ COM interfaces (SDK vtable order) */

struct IMMDevice;
struct IMMDeviceCollection;
struct IPropertyStore;
struct IMMNotificationClient;
struct IAudioSessionEvents;
struct IAudioSessionNotification;
struct IAudioEndpointVolumeCallback;

struct IMMNotificationClient : tt::IUnknown {
    virtual HRESULT WINAPI OnDeviceStateChanged(LPCWSTR id, DWORD state) = 0;
    virtual HRESULT WINAPI OnDeviceAdded(LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnDeviceRemoved(LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnDefaultDeviceChanged(int flow, int role, LPCWSTR id) = 0;
    virtual HRESULT WINAPI OnPropertyValueChanged(LPCWSTR id, const PROPERTYKEY key) = 0;
};

struct IPropertyStore : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

struct IMMDevice : tt::IUnknown {
    virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, PROPVARIANT *params, void **out) = 0;
    virtual HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore **out) = 0;
    virtual HRESULT WINAPI GetId(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetState(DWORD *state) = 0;
};

struct IMMDeviceCollection : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI Item(UINT i, IMMDevice **out) = 0;
};

struct IMMDeviceEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection **out) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice **out) = 0;
    virtual HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice **out) = 0;
    virtual HRESULT WINAPI RegisterEndpointNotificationCallback(IMMNotificationClient *cb) = 0;
    virtual HRESULT WINAPI UnregisterEndpointNotificationCallback(IMMNotificationClient *cb) = 0;
};

struct IMMEndpoint : tt::IUnknown {
    virtual HRESULT WINAPI GetDataFlow(int *flow) = 0;
};

struct IMMDeviceActivator : tt::IUnknown {
    virtual HRESULT WINAPI Activate(const GUID &iid, IMMDevice *dev, PROPVARIANT *params, void **out) = 0;
};

struct IAudioClient : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(int mode, DWORD flags, REFERENCE_TIME dur, REFERENCE_TIME period, const WAVEFORMATEX *fmt, const GUID *session) = 0;
    virtual HRESULT WINAPI GetBufferSize(UINT32 *frames) = 0;
    virtual HRESULT WINAPI GetStreamLatency(REFERENCE_TIME *lat) = 0;
    virtual HRESULT WINAPI GetCurrentPadding(UINT32 *frames) = 0;
    virtual HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *fmt, WAVEFORMATEX **closest) = 0;
    virtual HRESULT WINAPI GetMixFormat(WAVEFORMATEX **fmt) = 0;
    virtual HRESULT WINAPI GetDevicePeriod(REFERENCE_TIME *def, REFERENCE_TIME *min) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetEventHandle(HANDLE ev) = 0;
    virtual HRESULT WINAPI GetService(const GUID &iid, void **out) = 0;
};

struct IAudioClient2 : IAudioClient {
    virtual HRESULT WINAPI IsOffloadCapable(int category, BOOL *capable) = 0;
    virtual HRESULT WINAPI SetClientProperties(const void *props) = 0;
    virtual HRESULT WINAPI GetBufferSizeLimits(const WAVEFORMATEX *fmt, BOOL event, REFERENCE_TIME *min, REFERENCE_TIME *max) = 0;
};

struct IAudioClient3 : IAudioClient2 {
    virtual HRESULT WINAPI GetSharedModeEnginePeriod(const WAVEFORMATEX *fmt, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) = 0;
    virtual HRESULT WINAPI GetCurrentSharedModeEnginePeriod(WAVEFORMATEX **fmt, UINT32 *period) = 0;
    virtual HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX *fmt, const GUID *session) = 0;
};

struct IAudioRenderClient : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(UINT32 frames, BYTE **data) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames, DWORD flags) = 0;
};

struct IAudioCaptureClient : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames) = 0;
    virtual HRESULT WINAPI GetNextPacketSize(UINT32 *frames) = 0;
};

struct IAudioClock : tt::IUnknown {
    virtual HRESULT WINAPI GetFrequency(UINT64 *f) = 0;
    virtual HRESULT WINAPI GetPosition(UINT64 *pos, UINT64 *qpc) = 0;
    virtual HRESULT WINAPI GetCharacteristics(DWORD *c) = 0;
};

struct IAudioClock2 : tt::IUnknown {
    virtual HRESULT WINAPI GetDevicePosition(UINT64 *pos, UINT64 *qpc) = 0;
};

struct IAudioClockAdjustment : tt::IUnknown {
    virtual HRESULT WINAPI SetSampleRate(float rate) = 0;
};

struct IAudioAmbisonicsControl : tt::IUnknown {
    virtual HRESULT WINAPI SetData(const void *params, UINT32 size) = 0;
    virtual HRESULT WINAPI SetHeadTracking(BOOL on) = 0;
    virtual HRESULT WINAPI GetHeadTracking(BOOL *on) = 0;
    virtual HRESULT WINAPI SetRotation(float x, float y, float z, float w) = 0;
};

struct ISimpleAudioVolume : tt::IUnknown {
    virtual HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMasterVolume(float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *m) = 0;
};

struct IAudioStreamVolume : tt::IUnknown {
    virtual HRESULT WINAPI GetChannelCount(UINT32 *n) = 0;
    virtual HRESULT WINAPI SetChannelVolume(UINT32 i, float v) = 0;
    virtual HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) = 0;
    virtual HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v) = 0;
    virtual HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) = 0;
};

struct IChannelAudioVolume : tt::IUnknown {
    virtual HRESULT WINAPI GetChannelCount(UINT32 *n) = 0;
    virtual HRESULT WINAPI SetChannelVolume(UINT32 i, float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetChannelVolume(UINT32 i, float *v) = 0;
    virtual HRESULT WINAPI SetAllVolumes(UINT32 n, const float *v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetAllVolumes(UINT32 n, float *v) = 0;
};

struct IAudioSessionEvents : tt::IUnknown {
    virtual HRESULT WINAPI OnDisplayNameChanged(LPCWSTR name, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnIconPathChanged(LPCWSTR path, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnSimpleVolumeChanged(float vol, BOOL mute, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnChannelVolumeChanged(DWORD n, float *vols, DWORD changed, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnGroupingParamChanged(const GUID *g, const GUID *ctx) = 0;
    virtual HRESULT WINAPI OnStateChanged(int state) = 0;
    virtual HRESULT WINAPI OnSessionDisconnected(int reason) = 0;
};

struct IAudioSessionControl : tt::IUnknown {
    virtual HRESULT WINAPI GetState(int *state) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPWSTR *name) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCWSTR name, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetIconPath(LPWSTR *path) = 0;
    virtual HRESULT WINAPI SetIconPath(LPCWSTR path, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetGroupingParam(GUID *g) = 0;
    virtual HRESULT WINAPI SetGroupingParam(const GUID *g, const GUID *ctx) = 0;
    virtual HRESULT WINAPI RegisterAudioSessionNotification(IAudioSessionEvents *cb) = 0;
    virtual HRESULT WINAPI UnregisterAudioSessionNotification(IAudioSessionEvents *cb) = 0;
};

struct IAudioSessionControl2 : IAudioSessionControl {
    virtual HRESULT WINAPI GetSessionIdentifier(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetSessionInstanceIdentifier(LPWSTR *id) = 0;
    virtual HRESULT WINAPI GetProcessId(DWORD *pid) = 0;
    virtual HRESULT WINAPI IsSystemSoundsSession() = 0;
    virtual HRESULT WINAPI SetDuckingPreference(BOOL opt_out) = 0;
};

struct IAudioSessionEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(int *n) = 0;
    virtual HRESULT WINAPI GetSession(int i, IAudioSessionControl **out) = 0;
};

struct IAudioSessionNotification : tt::IUnknown {
    virtual HRESULT WINAPI OnSessionCreated(tt::IUnknown *session) = 0;
};

struct IAudioSessionManager : tt::IUnknown {
    virtual HRESULT WINAPI GetAudioSessionControl(const GUID *session, DWORD flags, IAudioSessionControl **out) = 0;
    virtual HRESULT WINAPI GetSimpleAudioVolume(const GUID *session, DWORD cross_process, ISimpleAudioVolume **out) = 0;
};

struct IAudioSessionManager2 : IAudioSessionManager {
    virtual HRESULT WINAPI GetSessionEnumerator(IAudioSessionEnumerator **out) = 0;
    virtual HRESULT WINAPI RegisterSessionNotification(IAudioSessionNotification *cb) = 0;
    virtual HRESULT WINAPI UnregisterSessionNotification(IAudioSessionNotification *cb) = 0;
    virtual HRESULT WINAPI RegisterDuckNotification(LPCWSTR session_id, tt::IUnknown *cb) = 0;
    virtual HRESULT WINAPI UnregisterDuckNotification(tt::IUnknown *cb) = 0;
};

struct IAudioEndpointVolumeCallback : tt::IUnknown {
    virtual HRESULT WINAPI OnNotify(AUDIO_VOLUME_NOTIFICATION_DATA *data) = 0;
};

struct IAudioEndpointVolume : tt::IUnknown {
    virtual HRESULT WINAPI RegisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) = 0;
    virtual HRESULT WINAPI UnregisterControlChangeNotify(IAudioEndpointVolumeCallback *cb) = 0;
    virtual HRESULT WINAPI GetChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI SetMasterVolumeLevel(float db, const GUID *ctx) = 0;
    virtual HRESULT WINAPI SetMasterVolumeLevelScalar(float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMasterVolumeLevel(float *db) = 0;
    virtual HRESULT WINAPI GetMasterVolumeLevelScalar(float *v) = 0;
    virtual HRESULT WINAPI SetChannelVolumeLevel(UINT ch, float db, const GUID *ctx) = 0;
    virtual HRESULT WINAPI SetChannelVolumeLevelScalar(UINT ch, float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetChannelVolumeLevel(UINT ch, float *db) = 0;
    virtual HRESULT WINAPI GetChannelVolumeLevelScalar(UINT ch, float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL m, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *m) = 0;
    virtual HRESULT WINAPI GetVolumeStepInfo(UINT *step, UINT *count) = 0;
    virtual HRESULT WINAPI VolumeStepUp(const GUID *ctx) = 0;
    virtual HRESULT WINAPI VolumeStepDown(const GUID *ctx) = 0;
    virtual HRESULT WINAPI QueryHardwareSupport(DWORD *mask) = 0;
    virtual HRESULT WINAPI GetVolumeRange(float *min, float *max, float *inc) = 0;
};

struct IAudioEndpointVolumeEx : IAudioEndpointVolume {
    virtual HRESULT WINAPI GetVolumeRangeChannel(UINT ch, float *min, float *max, float *inc) = 0;
};

struct IAudioMeterInformation : tt::IUnknown {
    virtual HRESULT WINAPI GetPeakValue(float *peak) = 0;
    virtual HRESULT WINAPI GetMeteringChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetChannelsPeakValues(UINT32 n, float *peaks) = 0;
    virtual HRESULT WINAPI QueryHardwareSupport(DWORD *mask) = 0;
};

struct ISpatialAudioObjectRenderStreamBase;
struct ISpatialAudioObjectRenderStreamNotify : tt::IUnknown {
    virtual HRESULT WINAPI OnAvailableDynamicObjectCountChange(ISpatialAudioObjectRenderStreamBase *stream, int64_t deadline, UINT32 object_count) = 0;
};

struct SpatialAudioObjectRenderStreamActivationParams {
    const WAVEFORMATEX *ObjectFormat;
    UINT32 StaticObjectTypeMask;
    UINT32 MinDynamicObjectCount;
    UINT32 MaxDynamicObjectCount;
    int Category;
    HANDLE EventHandle;
    ISpatialAudioObjectRenderStreamNotify *NotifyObject;
};
static_assert(sizeof(SpatialAudioObjectRenderStreamActivationParams) == (TT_64 ? 40 : 28));
static_assert(offsetof(SpatialAudioObjectRenderStreamActivationParams, EventHandle) == (TT_64 ? 24 : 20));
static_assert(offsetof(SpatialAudioObjectRenderStreamActivationParams, NotifyObject) == (TT_64 ? 32 : 24));

struct IAudioFormatEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT32 *count) = 0;
    virtual HRESULT WINAPI GetFormat(UINT32 index, WAVEFORMATEX **format) = 0;
};

struct ISpatialAudioClient : tt::IUnknown {
    virtual HRESULT WINAPI GetStaticObjectPosition(UINT32 type, float *x, float *y, float *z) = 0;
    virtual HRESULT WINAPI GetNativeStaticObjectTypeMask(UINT32 *mask) = 0;
    virtual HRESULT WINAPI GetMaxDynamicObjectCount(UINT32 *value) = 0;
    virtual HRESULT WINAPI GetSupportedAudioObjectFormatEnumerator(IAudioFormatEnumerator **enumerator) = 0;
    virtual HRESULT WINAPI GetMaxFrameCount(const WAVEFORMATEX *format, UINT32 *count) = 0;
    virtual HRESULT WINAPI IsAudioObjectFormatSupported(const WAVEFORMATEX *format) = 0;
    virtual HRESULT WINAPI IsSpatialAudioStreamAvailable(const GUID &stream_uuid, const PROPVARIANT *info) = 0;
    virtual HRESULT WINAPI ActivateSpatialAudioStream(const PROPVARIANT *params, const GUID &riid, void **stream) = 0;
};

struct ISpatialAudioClient2 : ISpatialAudioClient {
    virtual HRESULT WINAPI IsOffloadCapable(int category, BOOL *is_offload_capable) = 0;
    virtual HRESULT WINAPI GetMaxFrameCountForCategory(int category, BOOL offload_enabled, const WAVEFORMATEX *format, UINT32 *frame_count) = 0;
};

struct ISpatialAudioObjectBase : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(BYTE **buffer, UINT32 *bytes) = 0;
    virtual HRESULT WINAPI SetEndOfStream(UINT32 frames) = 0;
    virtual HRESULT WINAPI IsActive(BOOL *active) = 0;
    virtual HRESULT WINAPI GetAudioObjectType(UINT32 *type) = 0;
};

struct ISpatialAudioObject : ISpatialAudioObjectBase {
    virtual HRESULT WINAPI SetPosition(float x, float y, float z) = 0;
    virtual HRESULT WINAPI SetVolume(float vol) = 0;
};

struct ISpatialAudioObjectRenderStreamBase : tt::IUnknown {
    virtual HRESULT WINAPI GetAvailableDynamicObjectCount(UINT32 *count) = 0;
    virtual HRESULT WINAPI GetService(const GUID &riid, void **service) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI BeginUpdatingAudioObjects(UINT32 *count, UINT32 *frames) = 0;
    virtual HRESULT WINAPI EndUpdatingAudioObjects() = 0;
};

struct ISpatialAudioObjectRenderStream : ISpatialAudioObjectRenderStreamBase {
    virtual HRESULT WINAPI ActivateSpatialAudioObject(UINT32 type, ISpatialAudioObject **object) = 0;
};

/* ------------------------------------------------------------------ COM ABI layout assertions */

template <class I>
inline constexpr bool is_valid_com_interface_v =
    std::is_polymorphic_v<I> && std::is_base_of_v<tt::IUnknown, I> && sizeof(I) == sizeof(void *);

static_assert(is_valid_com_interface_v<IMMNotificationClient>);
static_assert(is_valid_com_interface_v<IPropertyStore>);
static_assert(is_valid_com_interface_v<IMMDevice>);
static_assert(is_valid_com_interface_v<IMMDeviceCollection>);
static_assert(is_valid_com_interface_v<IMMDeviceEnumerator>);
static_assert(is_valid_com_interface_v<IMMEndpoint>);
static_assert(is_valid_com_interface_v<IMMDeviceActivator>);
static_assert(is_valid_com_interface_v<IAudioClient>);
static_assert(is_valid_com_interface_v<IAudioClient2> && std::is_base_of_v<IAudioClient, IAudioClient2>);
static_assert(is_valid_com_interface_v<IAudioClient3> && std::is_base_of_v<IAudioClient2, IAudioClient3>);
static_assert(is_valid_com_interface_v<IAudioRenderClient>);
static_assert(is_valid_com_interface_v<IAudioCaptureClient>);
static_assert(is_valid_com_interface_v<IAudioClock>);
static_assert(is_valid_com_interface_v<IAudioClock2>);
static_assert(is_valid_com_interface_v<IAudioClockAdjustment>);
static_assert(is_valid_com_interface_v<IAudioAmbisonicsControl>);
static_assert(is_valid_com_interface_v<ISimpleAudioVolume>);
static_assert(is_valid_com_interface_v<IAudioStreamVolume>);
static_assert(is_valid_com_interface_v<IChannelAudioVolume>);
static_assert(is_valid_com_interface_v<IAudioSessionEvents>);
static_assert(is_valid_com_interface_v<IAudioSessionControl>);
static_assert(is_valid_com_interface_v<IAudioSessionControl2> && std::is_base_of_v<IAudioSessionControl, IAudioSessionControl2>);
static_assert(is_valid_com_interface_v<IAudioSessionEnumerator>);
static_assert(is_valid_com_interface_v<IAudioSessionNotification>);
static_assert(is_valid_com_interface_v<IAudioSessionManager>);
static_assert(is_valid_com_interface_v<IAudioSessionManager2> && std::is_base_of_v<IAudioSessionManager, IAudioSessionManager2>);
static_assert(is_valid_com_interface_v<IAudioEndpointVolumeCallback>);
static_assert(is_valid_com_interface_v<IAudioEndpointVolume>);
static_assert(is_valid_com_interface_v<IAudioEndpointVolumeEx> && std::is_base_of_v<IAudioEndpointVolume, IAudioEndpointVolumeEx>);
static_assert(is_valid_com_interface_v<IAudioMeterInformation>);
static_assert(is_valid_com_interface_v<IAudioFormatEnumerator>);
static_assert(is_valid_com_interface_v<ISpatialAudioClient>);
static_assert(is_valid_com_interface_v<ISpatialAudioClient2> && std::is_base_of_v<ISpatialAudioClient, ISpatialAudioClient2>);
static_assert(is_valid_com_interface_v<ISpatialAudioObjectBase>);
static_assert(is_valid_com_interface_v<ISpatialAudioObject> && std::is_base_of_v<ISpatialAudioObjectBase, ISpatialAudioObject>);
static_assert(is_valid_com_interface_v<ISpatialAudioObjectRenderStreamNotify>);
static_assert(is_valid_com_interface_v<ISpatialAudioObjectRenderStreamBase>);
static_assert(is_valid_com_interface_v<ISpatialAudioObjectRenderStream> && std::is_base_of_v<ISpatialAudioObjectRenderStreamBase, ISpatialAudioObjectRenderStream>);

/* ------------------------------------------------------------------ Win10 device interface path resolution */

inline constexpr char16_t DEVINTERFACE_AUDIO_RENDER_STR[]  = u"{e6327cad-dcec-4949-ae8a-991e976a79d2}";
inline constexpr char16_t DEVINTERFACE_AUDIO_CAPTURE_STR[] = u"{2eef81be-33fa-4800-9670-1cd474972c3f}";

inline bool wstr_ieq(const WCHAR *a, const char16_t *b)
{
    for (; *a && *b; a++, b++) {
        WCHAR x = *a, y = (WCHAR)*b;
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return false;
    }
    return !*a && !*b;
}

/* Strip optional "{N}." prefix (Win10/UWP device interface prefix) and parse "\\?\SWD#MMDEVAPI#<id>#{class}".
 * Returns true if path carries the SWD#MMDEVAPI prefix; sets *id_begin, *id_len, and *iface_class (or nullptr). */
inline bool parse_swd_device_path(const WCHAR *path, const WCHAR **id_begin, size_t *id_len, const WCHAR **iface_class)
{
    static constexpr char16_t prefix[] = u"\\\\?\\SWD#MMDEVAPI#";
    static constexpr size_t prefix_len = sizeof prefix / sizeof *prefix - 1;
    const WCHAR *s = path;
    if (s[0] == '{') {
        const WCHAR *q = s + 1;
        while (*q >= '0' && *q <= '9') q++;
        if (q > s + 1 && q[0] == '}' && q[1] == '.') s = q + 2;
    }
    for (size_t i = 0; i < prefix_len; i++) {
        WCHAR x = s[i], y = (WCHAR)prefix[i];
        if (!x) return false;
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return false;
    }
    const WCHAR *p = s + prefix_len, *hash = p;
    while (*hash && *hash != '#') hash++;
    *id_begin = p;
    *id_len = (size_t)(hash - p);
    *iface_class = *hash ? hash + 1 : nullptr;
    return true;
}

/* True when a render endpoint ID means "follow the default render endpoint". */
inline bool is_default_render_device_id(LPCWSTR device)
{
    return !device || !*device || wstr_ieq(device, DEVINTERFACE_AUDIO_RENDER_STR);
}

/* Resolve a render endpoint for XAudio2 / Media Foundation from NULL/"", DEVINTERFACE_AUDIO_RENDER,
 * Win10 "\\?\SWD#MMDEVAPI#<id>#{class}" (with optional "{N}." prefix), or a bare MMDevice endpoint ID. */
inline HRESULT resolve_render_device(IMMDeviceEnumerator *en, LPCWSTR device, int role, IMMDevice **out)
{
    *out = nullptr;
    if (is_default_render_device_id(device))
        return en->GetDefaultAudioEndpoint(0 /* eRender */, role, out);
    const WCHAR *id_begin = nullptr, *cls = nullptr;
    size_t id_len = 0;
    if (parse_swd_device_path(device, &id_begin, &id_len, &cls)) {
        if (!id_len || !cls || !wstr_ieq(cls, DEVINTERFACE_AUDIO_RENDER_STR)) return E_INVALIDARG;
        if (id_len > 5 && id_begin[5] == '1') return E_INVALIDARG;   /* capture endpoint with render class */
        WCHAR buf[128];
        if (id_len >= sizeof buf / sizeof *buf) return E_INVALIDARG;
        memcpy(buf, id_begin, id_len * sizeof(WCHAR));
        buf[id_len] = 0;
        return en->GetDevice(buf, out);
    }
    return en->GetDevice(device, out);
}

} // namespace tt_wasapi

/* audio.cpp, for the APIs above WASAPI: the owner of this event-driven client needs its event only while the stream runs and
 * something is queued or recorded, and when that ends. A program's client gives its event while stopped too, as on Windows */
void tt_audio_client_rests(tt_wasapi::IAudioClient *c);
