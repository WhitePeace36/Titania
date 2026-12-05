/*
 * Shared internal helpers for winmm and mmdevapi (src/winmm_wave.cpp, src/winmm_midi.cpp,
 * src/mmdevapi.cpp). All MMDevAPI/WASAPI COM interfaces come from the canonical src/wasapi_com.h.
 */
#pragma once
#include "wasapi_com.h"

namespace tt_wmm {
using WAVEFORMATEX_ = tt_wasapi::WAVEFORMATEX;
#pragma pack(push, 1)
struct WFX_EXT { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb, valid; DWORD mask; GUID sub; };   /* WAVEFORMATEXTENSIBLE */
#pragma pack(pop)
static_assert(sizeof(WFX_EXT) == sizeof(tt_wasapi::WAVEFORMATEXTENSIBLE));

using IUnk = tt::IUnknown;
using IPropertyStore_ = tt_wasapi::IPropertyStore;
using IMMDevice_ = tt_wasapi::IMMDevice;
using IMMDeviceCollection_ = tt_wasapi::IMMDeviceCollection;
using IMMDeviceEnumerator_ = tt_wasapi::IMMDeviceEnumerator;
using IMMNotificationClient_ = tt_wasapi::IMMNotificationClient;
using IMMDeviceActivator_ = tt_wasapi::IMMDeviceActivator;
using IAudioClient_ = tt_wasapi::IAudioClient;
using IAudioClient3_ = tt_wasapi::IAudioClient3;
using IAudioRenderClient_ = tt_wasapi::IAudioRenderClient;
using IAudioCaptureClient_ = tt_wasapi::IAudioCaptureClient;
using ISimpleAudioVolume_ = tt_wasapi::ISimpleAudioVolume;
using IAudioSessionEvents_ = tt_wasapi::IAudioSessionEvents;
using IAudioSessionControl_ = tt_wasapi::IAudioSessionControl;
using IAudioSessionManager_ = tt_wasapi::IAudioSessionManager;
} // namespace tt_wmm

/* src/winmm_midi.cpp, for the MCI sequencer: a short message on a midiOut handle played at its due
 * time (a 100 ns tt_monotonic_100ns() time; one in the future is played now) */
UINT tt_midi_short_at(HANDLE h, DWORD msg, uint64_t when);
