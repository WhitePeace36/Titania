/*
 * The slices of the MMDevAPI/WASAPI interfaces winmm and mmdevapi use (src/winmm_wave.cpp, src/winmm_midi.cpp,
 * src/mmdevapi.cpp),
 * vtable order as in the SDK. Outside an anonymous namespace: Titania calls them on objects it did
 * not define here (CLAUDE.md, "Known gotchas").
 */
#pragma once
#include "titania.h"
#include "com.h"

namespace tt_wmm {
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
#pragma pack(push, 1)
struct WFX_EXT { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb, valid; DWORD mask; GUID sub; };   /* WAVEFORMATEXTENSIBLE */
#pragma pack(pop)
static_assert(sizeof(WFX_EXT) == 40);
struct IUnk { virtual HRESULT WINAPI QueryInterface(const GUID &, void **) = 0; virtual ULONG WINAPI AddRef() = 0; virtual ULONG WINAPI Release() = 0; };
struct IPropertyStore_ : IUnk {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY &key, PROPVARIANT *v) = 0;
};
struct IMMDevice_ : IUnk {
    virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, void *params, void **out) = 0;
    virtual HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore_ **out) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **id) = 0;
};
struct IMMDeviceCollection_ : IUnk {
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI Item(UINT i, IMMDevice_ **out) = 0;
};
struct IMMNotificationClient_;
struct IMMDeviceEnumerator_ : IUnk {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection_ **out) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice_ **out) = 0;
    virtual HRESULT WINAPI GetDevice(const WCHAR *id, IMMDevice_ **out) = 0;
    virtual HRESULT WINAPI RegisterEndpointNotificationCallback(IMMNotificationClient_ *cb) = 0;
    virtual HRESULT WINAPI UnregisterEndpointNotificationCallback(IMMNotificationClient_ *cb) = 0;
};
struct IMMNotificationClient_ : IUnk {
    virtual HRESULT WINAPI OnDeviceStateChanged(const WCHAR *id, DWORD state) = 0;
    virtual HRESULT WINAPI OnDeviceAdded(const WCHAR *id) = 0;
    virtual HRESULT WINAPI OnDeviceRemoved(const WCHAR *id) = 0;
    virtual HRESULT WINAPI OnDefaultDeviceChanged(int flow, int role, const WCHAR *id) = 0;
    virtual HRESULT WINAPI OnPropertyValueChanged(const WCHAR *id, const PROPERTYKEY key) = 0;
};
struct IAudioClient_ : IUnk {
    virtual HRESULT WINAPI Initialize(int mode, DWORD flags, int64_t dur, int64_t period, const WAVEFORMATEX_ *fmt, const GUID *session) = 0;
    virtual HRESULT WINAPI GetBufferSize(UINT32 *frames) = 0;
    virtual HRESULT WINAPI GetStreamLatency(int64_t *lat) = 0;
    virtual HRESULT WINAPI GetCurrentPadding(UINT32 *frames) = 0;
    virtual HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX_ *fmt, WAVEFORMATEX_ **closest) = 0;
    virtual HRESULT WINAPI GetMixFormat(WAVEFORMATEX_ **fmt) = 0;
    virtual HRESULT WINAPI GetDevicePeriod(int64_t *def, int64_t *min) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetEventHandle(HANDLE ev) = 0;
    virtual HRESULT WINAPI GetService(const GUID &iid, void **out) = 0;
};
struct IAudioRenderClient_ : IUnk {
    virtual HRESULT WINAPI GetBuffer(UINT32 frames, BYTE **data) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames, DWORD flags) = 0;
};
struct IAudioCaptureClient_ : IUnk {
    virtual HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames) = 0;
    virtual HRESULT WINAPI GetNextPacketSize(UINT32 *frames) = 0;
};
struct IAudioClient3_ : IAudioClient_ {
    virtual HRESULT WINAPI IsOffloadCapable(int category, BOOL *capable) = 0;
    virtual HRESULT WINAPI SetClientProperties(const void *props) = 0;
    virtual HRESULT WINAPI GetBufferSizeLimits(const WAVEFORMATEX_ *fmt, BOOL event, int64_t *min, int64_t *max) = 0;
    virtual HRESULT WINAPI GetSharedModeEnginePeriod(const WAVEFORMATEX_ *fmt, UINT32 *def, UINT32 *fund, UINT32 *min, UINT32 *max) = 0;
    virtual HRESULT WINAPI GetCurrentSharedModeEnginePeriod(WAVEFORMATEX_ **fmt, UINT32 *period) = 0;
    virtual HRESULT WINAPI InitializeSharedAudioStream(DWORD flags, UINT32 period, const WAVEFORMATEX_ *fmt, const GUID *session) = 0;
};
struct ISimpleAudioVolume_ : IUnk {
    virtual HRESULT WINAPI SetMasterVolume(float v, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMasterVolume(float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL mute, const GUID *ctx) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *mute) = 0;
};

} // namespace tt_wmm

/* src/winmm_midi.cpp, for the MCI sequencer: a short message on a midiOut handle played at its due
 * time (a 100 ns tt_monotonic_100ns() time; one in the future is played now) */
UINT tt_midi_short_at(HANDLE h, DWORD msg, uint64_t when);
