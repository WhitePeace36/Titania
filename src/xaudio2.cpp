/*
 * Builtin XAudio2 (xaudio2_9/2_8 with their redist names, and the COM-registered 2.4-2.7) and
 * X3DAudio, so games run without the DirectX redistributable. A redistributable DLL that is
 * present (next to the game, in the prefix's system32, TITANIA_DLL_PATH) still wins: the loader
 * prefers native xaudio2_*.dll, and the 2.7 class factories hand activation to a native
 * xaudio2_7.dll when one loads.
 *
 * Engine: one Windows thread per IXAudio2 renders 10 ms processing passes into a shared-mode
 * IAudioClient (float, the mastering voice's channels and rate; the sound server converts) and
 * runs the callbacks. A pass runs every voice in the order XAudio2 defines: source voices
 * (decode -> sample-rate conversion -> filter -> effect chain -> volume -> sends with their output
 * matrices and send filters), submix voices by processing stage (mix -> filter -> effects ->
 * volume -> rate conversion -> sends), then the mastering voice (effects -> volume -> device).
 * Rates that are not a multiple of 100 Hz get passes of alternating length, so voices at the same
 * rate always agree on a pass's frame count.
 *
 * Source voices decode PCM (8/16/24/32-bit, float, extensible), MS ADPCM, and through FFmpeg
 * (src/xaudio2_codec.cpp) xWMA (WMA v2 and WMA Pro, with the XAUDIO2_BUFFER_WMA packet tables) and
 * XMA2 when FFmpeg has that decoder; compressed buffers decode packet by packet into a small cache
 * and seek through the packet tables for play and loop regions. Buffers support play
 * regions, loop regions and counts, ExitLoop, END_OF_STREAM, Flush and Discontinuity with the
 * callbacks Windows makes. Rate conversion is 4-point Catmull-Rom interpolation (exact when the
 * rates match). Operation sets (CommitChanges) defer calls. Effects are XAPOs: the application's,
 * and the builtin volume meter and reverb (CreateAudioVolumeMeter/CreateAudioReverb).
 *
 * The engine lock is recursive and held during a pass, so callbacks may call back into XAudio2
 * (SubmitSourceBuffer from OnBufferEnd, as games do). CreateFX makes the xapofx effects (FXEQ,
 * FXEcho, FXMasteringLimiter, FXReverb). Not implemented: XAudio2 2.0-2.3.
 */
#include "com.h"
#include "mmcss.h"
#include <algorithm>
#include <deque>
#include <functional>
#include <math.h>
#include <string>
#include <vector>

/* src/xaudio2_codec.cpp: xWMA/XMA2 packets -> interleaved float (nullptr/-1 without FFmpeg) */
struct tt_xa_codec;
tt_xa_codec *tt_xa_codec_open(WORD tag, unsigned ch, unsigned rate, unsigned block, unsigned avg_bytes, unsigned bits, DWORD mask,
                              const BYTE *extra, unsigned extra_len);
int tt_xa_codec_decode(tt_xa_codec *c, const BYTE *data, unsigned len, std::vector<float> *out);
void tt_xa_codec_flush(tt_xa_codec *c);
void tt_xa_codec_close(tt_xa_codec *c);

/* Interfaces Titania calls on application objects (callbacks, XAPOs) need external linkage:
 * CLAUDE.md, "Known gotchas". Layouts follow the SDK's xaudio2.h/xapo.h (2.8/2.9). */
namespace tt_xa2 {
#pragma pack(push, 1)
struct WAVEFORMATEX { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE { WAVEFORMATEX Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
/* xaudio2.h packs its structures (pointers after a UINT32 sit at offset 4) */
#pragma pack(push, 1)
struct XAUDIO2_VOICE_DETAILS { UINT32 CreationFlags, ActiveFlags, InputChannels, InputSampleRate; };
struct IXAudio2Voice;
struct XAUDIO2_SEND_DESCRIPTOR { UINT32 Flags; IXAudio2Voice *pOutputVoice; };
struct XAUDIO2_VOICE_SENDS { UINT32 SendCount; XAUDIO2_SEND_DESCRIPTOR *pSends; };
struct XAUDIO2_EFFECT_DESCRIPTOR { tt::IUnknown *pEffect; BOOL InitialState; UINT32 OutputChannels; };
struct XAUDIO2_EFFECT_CHAIN { UINT32 EffectCount; XAUDIO2_EFFECT_DESCRIPTOR *pEffectDescriptors; };
struct XAUDIO2_FILTER_PARAMETERS { int Type; float Frequency, OneOverQ; };
struct XAUDIO2_BUFFER { UINT32 Flags, AudioBytes; const BYTE *pAudioData; UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount; void *pContext; };
struct XAUDIO2_BUFFER_WMA { const UINT32 *pDecodedPacketCumulativeBytes; UINT32 PacketCount; };
struct XAUDIO2_VOICE_STATE { void *pCurrentBufferContext; UINT32 BuffersQueued; UINT64 SamplesPlayed; };
struct XAUDIO2_PERFORMANCE_DATA {
    UINT64 AudioCyclesSinceLastQuery, TotalCyclesSinceLastQuery;
    UINT32 MinimumCyclesPerQuantum, MaximumCyclesPerQuantum, MemoryUsageInBytes, CurrentLatencyInSamples, GlitchesSinceEngineStarted,
        ActiveSourceVoiceCount, TotalSourceVoiceCount, ActiveSubmixVoiceCount, ActiveResamplerCount, ActiveMatrixMixCount,
        ActiveXmaSourceVoices, ActiveXmaStreams;
};
struct XAUDIO2_DEVICE_DETAILS { WCHAR DeviceID[256]; WCHAR DisplayName[256]; int Role; WAVEFORMATEXTENSIBLE OutputFormat; };
#pragma pack(pop)
/* the SDK's sizes (x86-64 / i686 mingw-w64 headers); a single 64-bit set broke the 32-bit build */
static_assert(sizeof(XAUDIO2_BUFFER) == (TT_64 ? 44 : 36) && sizeof(XAUDIO2_SEND_DESCRIPTOR) == (TT_64 ? 12 : 8) &&
              sizeof(XAUDIO2_VOICE_STATE) == (TT_64 ? 20 : 16) && sizeof(XAUDIO2_EFFECT_DESCRIPTOR) == (TT_64 ? 16 : 12) &&
              sizeof(XAUDIO2_BUFFER_WMA) == (TT_64 ? 12 : 8) && sizeof(XAUDIO2_VOICE_SENDS) == (TT_64 ? 12 : 8) &&
              sizeof(XAUDIO2_EFFECT_CHAIN) == (TT_64 ? 12 : 8) && sizeof(XAUDIO2_PERFORMANCE_DATA) == 64);

struct IXAudio2EngineCallback {
    virtual void WINAPI OnProcessingPassStart() = 0;
    virtual void WINAPI OnProcessingPassEnd() = 0;
    virtual void WINAPI OnCriticalError(HRESULT error) = 0;
};
struct IXAudio2VoiceCallback {
    virtual void WINAPI OnVoiceProcessingPassStart(UINT32 bytes_required) = 0;
    virtual void WINAPI OnVoiceProcessingPassEnd() = 0;
    virtual void WINAPI OnStreamEnd() = 0;
    virtual void WINAPI OnBufferStart(void *ctx) = 0;
    virtual void WINAPI OnBufferEnd(void *ctx) = 0;
    virtual void WINAPI OnLoopEnd(void *ctx) = 0;
    virtual void WINAPI OnVoiceError(void *ctx, HRESULT error) = 0;
};
struct IXAudio2Voice {
    virtual void WINAPI GetVoiceDetails(XAUDIO2_VOICE_DETAILS *details) = 0;
    virtual HRESULT WINAPI SetOutputVoices(const XAUDIO2_VOICE_SENDS *sends) = 0;
    virtual HRESULT WINAPI SetEffectChain(const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI EnableEffect(UINT32 index, UINT32 opset) = 0;
    virtual HRESULT WINAPI DisableEffect(UINT32 index, UINT32 opset) = 0;
    virtual void WINAPI GetEffectState(UINT32 index, BOOL *enabled) = 0;
    virtual HRESULT WINAPI SetEffectParameters(UINT32 index, const void *params, UINT32 size, UINT32 opset) = 0;
    virtual HRESULT WINAPI GetEffectParameters(UINT32 index, void *params, UINT32 size) = 0;
    virtual HRESULT WINAPI SetFilterParameters(const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) = 0;
    virtual void WINAPI GetFilterParameters(XAUDIO2_FILTER_PARAMETERS *p) = 0;
    virtual HRESULT WINAPI SetOutputFilterParameters(IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) = 0;
    virtual void WINAPI GetOutputFilterParameters(IXAudio2Voice *dst, XAUDIO2_FILTER_PARAMETERS *p) = 0;
    virtual HRESULT WINAPI SetVolume(float v, UINT32 opset) = 0;
    virtual void WINAPI GetVolume(float *v) = 0;
    virtual HRESULT WINAPI SetChannelVolumes(UINT32 n, const float *v, UINT32 opset) = 0;
    virtual void WINAPI GetChannelVolumes(UINT32 n, float *v) = 0;
    virtual HRESULT WINAPI SetOutputMatrix(IXAudio2Voice *dst, UINT32 src_ch, UINT32 dst_ch, const float *m, UINT32 opset) = 0;
    virtual void WINAPI GetOutputMatrix(IXAudio2Voice *dst, UINT32 src_ch, UINT32 dst_ch, float *m) = 0;
    virtual void WINAPI DestroyVoice() = 0;
};
struct IXAudio2SourceVoice : IXAudio2Voice {
    virtual HRESULT WINAPI Start(UINT32 flags, UINT32 opset) = 0;
    virtual HRESULT WINAPI Stop(UINT32 flags, UINT32 opset) = 0;
    virtual HRESULT WINAPI SubmitSourceBuffer(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma) = 0;
    virtual HRESULT WINAPI FlushSourceBuffers() = 0;
    virtual HRESULT WINAPI Discontinuity() = 0;
    virtual HRESULT WINAPI ExitLoop(UINT32 opset) = 0;
    virtual void WINAPI GetState(XAUDIO2_VOICE_STATE *state, UINT32 flags) = 0;   /* 2.7: IXAudio2SourceVoice27 */
    virtual HRESULT WINAPI SetFrequencyRatio(float ratio, UINT32 opset) = 0;
    virtual void WINAPI GetFrequencyRatio(float *ratio) = 0;
    virtual HRESULT WINAPI SetSourceSampleRate(UINT32 rate) = 0;
};
/* 2.7's source voice: GetState has no flags argument (with stdcall on i386 the callee pops the
 * arguments, so the two must be different functions) */
struct IXAudio2SourceVoice27 : IXAudio2Voice {
    virtual HRESULT WINAPI Start(UINT32 flags, UINT32 opset) = 0;
    virtual HRESULT WINAPI Stop(UINT32 flags, UINT32 opset) = 0;
    virtual HRESULT WINAPI SubmitSourceBuffer(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma) = 0;
    virtual HRESULT WINAPI FlushSourceBuffers() = 0;
    virtual HRESULT WINAPI Discontinuity() = 0;
    virtual HRESULT WINAPI ExitLoop(UINT32 opset) = 0;
    virtual void WINAPI GetState(XAUDIO2_VOICE_STATE *state) = 0;
    virtual HRESULT WINAPI SetFrequencyRatio(float ratio, UINT32 opset) = 0;
    virtual void WINAPI GetFrequencyRatio(float *ratio) = 0;
    virtual HRESULT WINAPI SetSourceSampleRate(UINT32 rate) = 0;
};
struct IXAudio2SubmixVoice : IXAudio2Voice {};
struct IXAudio2MasteringVoice : IXAudio2Voice {
    virtual HRESULT WINAPI GetChannelMask(DWORD *mask) = 0;   /* 2.8+ */
};
struct IXAudio2 : tt::IUnknown {
    virtual HRESULT WINAPI RegisterForCallbacks(IXAudio2EngineCallback *cb) = 0;
    virtual void WINAPI UnregisterForCallbacks(IXAudio2EngineCallback *cb) = 0;
    virtual HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio,
                                             IXAudio2VoiceCallback *cb, const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage,
                                             const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device,
                                                const XAUDIO2_EFFECT_CHAIN *chain, int category) = 0;
    virtual HRESULT WINAPI StartEngine() = 0;
    virtual void WINAPI StopEngine() = 0;
    virtual HRESULT WINAPI CommitChanges(UINT32 opset) = 0;
    virtual void WINAPI GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *perf) = 0;
    virtual void WINAPI SetDebugConfiguration(const void *config, void *reserved) = 0;
};
struct IXAudio27 : tt::IUnknown {
    virtual HRESULT WINAPI GetDeviceCount(UINT32 *count) = 0;
    virtual HRESULT WINAPI GetDeviceDetails(UINT32 index, XAUDIO2_DEVICE_DETAILS *details) = 0;
    virtual HRESULT WINAPI Initialize(UINT32 flags, UINT32 processor) = 0;
    virtual HRESULT WINAPI RegisterForCallbacks(IXAudio2EngineCallback *cb) = 0;
    virtual void WINAPI UnregisterForCallbacks(IXAudio2EngineCallback *cb) = 0;
    virtual HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio,
                                             IXAudio2VoiceCallback *cb, const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage,
                                             const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 index,
                                                const XAUDIO2_EFFECT_CHAIN *chain) = 0;
    virtual HRESULT WINAPI StartEngine() = 0;
    virtual void WINAPI StopEngine() = 0;
    virtual HRESULT WINAPI CommitChanges(UINT32 opset) = 0;
    virtual void WINAPI GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *perf) = 0;
    virtual void WINAPI SetDebugConfiguration(const void *config, void *reserved) = 0;
};
struct IXAudio2Extension : tt::IUnknown {
    virtual void WINAPI GetProcessingQuantum(UINT32 *num, UINT32 *den) = 0;
    virtual void WINAPI GetProcessor(UINT32 *processor) = 0;
};

struct XAPO_REGISTRATION_PROPERTIES {
    GUID clsid; WCHAR FriendlyName[256], CopyrightInfo[256];
    UINT32 MajorVersion, MinorVersion, Flags, MinInputBufferCount, MaxInputBufferCount, MinOutputBufferCount, MaxOutputBufferCount;
};
struct XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; };
struct XAPO_PROCESS_BUFFER_PARAMETERS { void *pBuffer; int BufferFlags; UINT32 ValidFrameCount; };
struct IXAPO : tt::IUnknown {
    virtual HRESULT WINAPI GetRegistrationProperties(XAPO_REGISTRATION_PROPERTIES **props) = 0;
    virtual HRESULT WINAPI IsInputFormatSupported(const WAVEFORMATEX *out, const WAVEFORMATEX *in, WAVEFORMATEX **supported) = 0;
    virtual HRESULT WINAPI IsOutputFormatSupported(const WAVEFORMATEX *in, const WAVEFORMATEX *out, WAVEFORMATEX **supported) = 0;
    virtual HRESULT WINAPI Initialize(const void *data, UINT32 size) = 0;
    virtual void WINAPI Reset() = 0;
    virtual HRESULT WINAPI LockForProcess(UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 nout,
                                          const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) = 0;
    virtual void WINAPI UnlockForProcess() = 0;
    virtual void WINAPI Process(UINT32 nin, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 nout, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) = 0;
    virtual UINT32 WINAPI CalcInputFrames(UINT32 out_frames) = 0;
    virtual UINT32 WINAPI CalcOutputFrames(UINT32 in_frames) = 0;
};
struct IXAPOParameters : tt::IUnknown {
    virtual void WINAPI SetParameters(const void *params, UINT32 size) = 0;
    virtual void WINAPI GetParameters(void *params, UINT32 size) = 0;
};
/* WASAPI slices used for the mastering voice (SDK vtable order) */
struct IAudioClient_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(int mode, DWORD flags, int64_t dur, int64_t period, const WAVEFORMATEX *fmt, const GUID *session) = 0;
    virtual HRESULT WINAPI GetBufferSize(UINT32 *frames) = 0;
    virtual HRESULT WINAPI GetStreamLatency(int64_t *lat) = 0;
    virtual HRESULT WINAPI GetCurrentPadding(UINT32 *frames) = 0;
    virtual HRESULT WINAPI IsFormatSupported(int mode, const WAVEFORMATEX *fmt, WAVEFORMATEX **closest) = 0;
    virtual HRESULT WINAPI GetMixFormat(WAVEFORMATEX **fmt) = 0;
    virtual HRESULT WINAPI GetDevicePeriod(int64_t *def, int64_t *min) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetEventHandle(HANDLE ev) = 0;
    virtual HRESULT WINAPI GetService(const GUID &iid, void **out) = 0;
};
struct IAudioRenderClient_ : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(UINT32 frames, BYTE **data) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames, DWORD flags) = 0;
};
struct IPropertyStore_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY &key, PROPVARIANT *v) = 0;
};
struct IMMDevice_ : tt::IUnknown {
    virtual HRESULT WINAPI Activate(const GUID &iid, DWORD ctx, void *params, void **out) = 0;
    virtual HRESULT WINAPI OpenPropertyStore(DWORD access, IPropertyStore_ **out) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **id) = 0;
};
struct IMMDeviceCollection_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *n) = 0;
    virtual HRESULT WINAPI Item(UINT i, IMMDevice_ **out) = 0;
};
struct IMMDeviceEnumerator_ : tt::IUnknown {
    virtual HRESULT WINAPI EnumAudioEndpoints(int flow, DWORD mask, IMMDeviceCollection_ **out) = 0;
    virtual HRESULT WINAPI GetDefaultAudioEndpoint(int flow, int role, IMMDevice_ **out) = 0;
    virtual HRESULT WINAPI GetDevice(LPCWSTR id, IMMDevice_ **out) = 0;
};
struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
} // namespace tt_xa2
using namespace tt_xa2;

namespace {

#define XAUDIO2_E_INVALID_CALL ((HRESULT)0x88960001)
#define XAUDIO2_E_DEVICE_INVALIDATED ((HRESULT)0x88960004)
#define XAPO_E_FORMAT_UNSUPPORTED ((HRESULT)0x88970001)
constexpr UINT32 XAUDIO2_COMMIT_NOW = 0, XAUDIO2_VOICE_NOPITCH = 0x2, XAUDIO2_VOICE_NOSRC = 0x4, XAUDIO2_VOICE_USEFILTER = 0x8,
    XAUDIO2_VOICE_MUSIC = 0x10, XAUDIO2_PLAY_TAILS = 0x20, XAUDIO2_END_OF_STREAM = 0x40, XAUDIO2_SEND_USEFILTER = 0x80,
    XAUDIO2_VOICE_NOSAMPLESPLAYED = 0x100, XAUDIO2_DEBUG_ENGINE = 0x1, XAUDIO2_MAX_QUEUED_BUFFERS = 64, XAUDIO2_MAX_LOOP_COUNT = 254,
    XAUDIO2_LOOP_INFINITE = 255, XAUDIO2_MAX_AUDIO_CHANNELS = 64, XAUDIO2_MIN_SAMPLE_RATE = 1000, XAUDIO2_MAX_SAMPLE_RATE = 200000;
constexpr float XAUDIO2_MAX_VOLUME_LEVEL = 16777216.0f, XAUDIO2_MIN_FREQ_RATIO = 1.0f / 1024, XAUDIO2_MAX_FREQ_RATIO = 1024.0f;
enum { LowPassFilter, BandPassFilter, HighPassFilter, NotchFilter, LowPassOnePoleFilter, HighPassOnePoleFilter };
enum { XAPO_FLAG_CHANNELS_MUST_MATCH = 1, XAPO_FLAG_FRAMERATE_MUST_MATCH = 2, XAPO_FLAG_INPLACE_SUPPORTED = 0x10, XAPO_FLAG_INPLACE_REQUIRED = 0x20 };

TT_GUID(IID_IXAudio2_29, 0x2B02E3CF, 0x2E0B, 0x4EC3, 0xBE, 0x45, 0x1B, 0x2A, 0x3F, 0xE7, 0x21, 0x0D);
TT_GUID(IID_IXAudio2_28, 0x60D8DAC8, 0x5AA1, 0x4E8E, 0xB5, 0x97, 0x2F, 0x5E, 0x28, 0x83, 0xD4, 0x84);
TT_GUID(IID_IXAudio2_27, 0x8BCF1F58, 0x9FE7, 0x4583, 0x8A, 0xC6, 0xE2, 0xAD, 0xC4, 0x65, 0xC8, 0xBB);
TT_GUID(IID_IXAudio2Extension, 0x84AC29BB, 0xD619, 0x44D2, 0xB1, 0x97, 0xE4, 0xAC, 0xF7, 0xDF, 0x3E, 0xD6);
TT_GUID(IID_IXAPO, 0xA410B984, 0x9839, 0x4819, 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB);
TT_GUID(IID_IXAPO27, 0xA90BC001, 0xE897, 0xE897, 0x55, 0xE4, 0x9E, 0x47, 0x00, 0x00, 0x00, 0x00);
TT_GUID(IID_IXAPOParameters, 0x26D95C66, 0x80F2, 0x499A, 0xAD, 0x54, 0x5A, 0xE7, 0xF0, 0x1C, 0x6D, 0x98);
TT_GUID(IID_IXAPO27Parameters, 0xA90BC001, 0xE897, 0xE897, 0x55, 0xE4, 0x9E, 0x47, 0x00, 0x00, 0x00, 0x01);
TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IAudioClient_, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioRenderClient_, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(KSDATAFORMAT_SUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(FMTID_Device_, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
/* 2.7 classes; 2.4-2.6 share the 2.7 interfaces */
TT_GUID(CLSID_XAudio2_27, 0x5A508685, 0xA254, 0x4FBA, 0x9B, 0x82, 0x9A, 0x24, 0xB0, 0x03, 0x06, 0xAF);
TT_GUID(CLSID_XAudio2_27d, 0xDB05EA35, 0x0329, 0x4D4B, 0xA5, 0x3A, 0x6D, 0xEA, 0xD0, 0x3D, 0x38, 0x52);
TT_GUID(CLSID_XAudio2_26, 0x3EDA9B49, 0x2085, 0x498B, 0x9B, 0xB2, 0x39, 0xA6, 0x77, 0x84, 0x93, 0xDE);
TT_GUID(CLSID_XAudio2_25, 0x4C9B6DDE, 0x6809, 0x46E6, 0xA2, 0x78, 0x9B, 0x6A, 0x97, 0x58, 0x86, 0x70);
TT_GUID(CLSID_XAudio2_24, 0x03219E78, 0x5BC3, 0x44D1, 0xB9, 0x2E, 0xF6, 0x3D, 0x89, 0xCC, 0x65, 0x26);
TT_GUID(CLSID_AudioVolumeMeter_27, 0xCAC1105F, 0x619B, 0x4D04, 0x83, 0x1A, 0x44, 0xE1, 0xCB, 0xF1, 0x2D, 0x57);
TT_GUID(CLSID_AudioReverb_27, 0x6A93130E, 0x1D53, 0x41D1, 0xA9, 0xCF, 0xE7, 0x58, 0x80, 0x0B, 0xB1, 0x79);

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ formats */

struct SrcFormat {
    WORD tag = 1, ch = 1, bits = 16, block = 2;   /* tag: 1 PCM, 3 float, 2 MS ADPCM, 0x161/0x162 xWMA, 0x166 XMA2 */
    UINT32 rate = 44100, spb = 0;                  /* ADPCM samples per block */
    DWORD mask = 0, avg = 0;
    short coef[7][2];
    std::vector<BYTE> extra;                       /* compressed formats: the bytes after WAVEFORMATEX */
};
constexpr WORD WAVE_FORMAT_WMAUDIO2 = 0x161, WAVE_FORMAT_WMAUDIO3 = 0x162, WAVE_FORMAT_XMA2 = 0x166;
constexpr UINT32 XMA_PACKET = 2048;
inline bool compressed(const SrcFormat &f) { return f.tag == WAVE_FORMAT_WMAUDIO2 || f.tag == WAVE_FORMAT_WMAUDIO3 || f.tag == WAVE_FORMAT_XMA2; }
inline UINT32 packet_bytes(const SrcFormat &f) { return f.tag == WAVE_FORMAT_XMA2 ? XMA_PACKET : f.block; }
const short adpcm_std_coef[7][2] = { { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 } };

DWORD default_mask(unsigned ch)
{
    static const DWORD m[] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3F, 0x13F, 0x63F };
    return ch < 9 ? m[ch] : 0;
}

bool parse_src_format(const WAVEFORMATEX *wf, SrcFormat *f)
{
    WORD tag = wf->wFormatTag;
    f->ch = wf->nChannels; f->rate = wf->nSamplesPerSec; f->bits = wf->wBitsPerSample; f->block = wf->nBlockAlign;
    f->mask = default_mask(f->ch);
    if (tag == 0xFFFE) {
        if (wf->cbSize < 22) return false;
        auto *x = (const WAVEFORMATEXTENSIBLE *)wf;
        if (x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM_) tag = 1;
        else if (x->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_) tag = 3;
        else return false;
        if ((unsigned)__builtin_popcount(x->dwChannelMask) == f->ch) f->mask = x->dwChannelMask;
    }
    if (!f->ch || f->ch > XAUDIO2_MAX_AUDIO_CHANNELS || f->rate < XAUDIO2_MIN_SAMPLE_RATE || f->rate > XAUDIO2_MAX_SAMPLE_RATE) return false;
    f->tag = tag;
    f->avg = wf->nAvgBytesPerSec;
    if (tag == WAVE_FORMAT_WMAUDIO2 || tag == WAVE_FORMAT_WMAUDIO3) {   /* xWMA: whole packets of nBlockAlign bytes */
        if (!f->block || !f->avg || f->ch > 8) return false;
        f->extra.assign((const BYTE *)(wf + 1), (const BYTE *)(wf + 1) + wf->cbSize);
        return true;
    }
    if (tag == WAVE_FORMAT_XMA2) {   /* XMA2WAVEFORMATEX: the 34-byte tail is the decoder's setup */
        if (wf->cbSize < 34) return false;
        const BYTE *x = (const BYTE *)(wf + 1);
        DWORD m = x[2] | x[3] << 8 | x[4] << 16 | (DWORD)x[5] << 24;
        if ((unsigned)__builtin_popcount(m) == f->ch) f->mask = m;
        f->extra.assign(x, x + 34);
        return true;
    }
    if (tag == 1) return (f->bits == 8 || f->bits == 16 || f->bits == 24 || f->bits == 32) && f->block == f->ch * f->bits / 8;
    if (tag == 3) return f->bits == 32 && f->block == f->ch * 4;
    if (tag == 2) {   /* ADPCMWAVEFORMAT: wSamplesPerBlock, wNumCoef, the standard coefficients */
        if (wf->cbSize < 32 || f->ch > 2 || f->bits != 4) return false;
        const BYTE *x = (const BYTE *)(wf + 1);
        f->spb = x[0] | x[1] << 8;
        unsigned ncoef = x[2] | x[3] << 8;
        if (ncoef < 7 || !f->spb || f->block != (f->spb - 2) * f->ch / 2 + 7 * f->ch) return false;
        for (int i = 0; i < 7; i++) { f->coef[i][0] = (short)(x[4 + i * 4] | x[5 + i * 4] << 8); f->coef[i][1] = (short)(x[6 + i * 4] | x[7 + i * 4] << 8); }
        return true;
    }
    return false;
}

/* one MS ADPCM block -> samples (interleaved) */
void adpcm_decode(const SrcFormat &f, const BYTE *in, float *out)
{
    int ch = f.ch, pred[2], delta[2], s1[2], s2[2];
    const BYTE *p = in;
    for (int c = 0; c < ch; c++) pred[c] = *p++ > 6 ? 0 : p[-1];
    for (int c = 0; c < ch; c++) { delta[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { s1[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { s2[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { out[c] = s2[c] / 32768.0f; out[ch + c] = s1[c] / 32768.0f; }
    static const int adapt[16] = { 230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230 };
    UINT32 n = (f.spb - 2) * ch;
    for (UINT32 i = 0; i < n; i++) {
        int c = i % ch, nib = (i & 1) ? (p[i / 2] & 0xF) : (p[i / 2] >> 4);
        int snib = nib & 8 ? nib - 16 : nib;
        int pr = (s1[c] * f.coef[pred[c]][0] + s2[c] * f.coef[pred[c]][1]) / 256 + snib * delta[c];
        if (pr > 32767) pr = 32767;
        if (pr < -32768) pr = -32768;
        s2[c] = s1[c]; s1[c] = pr;
        delta[c] = adapt[nib] * delta[c] / 256;
        if (delta[c] < 16) delta[c] = 16;
        out[2 * ch + i] = pr / 32768.0f;
    }
}

/* ------------------------------------------------------------------ filters */

struct Svf { float low = 0, band = 0; };
/* the state-variable filter of the XAudio2 documentation (Frequency = 2 sin(pi f / rate)); one-pole types in 2.8+ */
void run_filter(const XAUDIO2_FILTER_PARAMETERS &p, std::vector<Svf> &st, float *buf, UINT32 frames, UINT32 ch)
{
    if (st.size() < ch) st.resize(ch);
    if (p.Type == LowPassFilter && p.Frequency >= 1.0f) return;   /* the default: no filtering */
    for (UINT32 c = 0; c < ch; c++) {
        Svf &s = st[c];
        for (UINT32 i = 0; i < frames; i++) {
            float x = buf[i * ch + c], y;
            if (p.Type == LowPassOnePoleFilter || p.Type == HighPassOnePoleFilter) {
                s.low += p.Frequency * (x - s.low);
                y = p.Type == LowPassOnePoleFilter ? s.low : x - s.low;
            } else {
                s.low += p.Frequency * s.band;
                float high = x - s.low - p.OneOverQ * s.band;
                s.band += p.Frequency * high;
                switch (p.Type) {
                case LowPassFilter: y = s.low; break;
                case BandPassFilter: y = s.band; break;
                case HighPassFilter: y = high; break;
                default: y = high + s.low; break;   /* notch */
                }
            }
            buf[i * ch + c] = y;
        }
    }
}
bool filter_ok(const XAUDIO2_FILTER_PARAMETERS *p, bool v27)
{
    return p && p->Type >= 0 && p->Type <= (v27 ? NotchFilter : HighPassOnePoleFilter) && p->Frequency >= 0.0f && p->Frequency <= 1.0f &&
           p->OneOverQ > 0.0f && p->OneOverQ <= 1.5f;
}

/* ------------------------------------------------------------------ default output matrix */
/* same layout: identity; mono: front left/right; to mono: the average; otherwise by speaker
 * position, with the usual downmix weights for missing speakers. m[d * src + s] */
void default_matrix(UINT32 sch, DWORD smask, UINT32 dch, DWORD dmask, float *m)
{
    memset(m, 0, sizeof(float) * sch * dch);
    if (sch == dch) { for (UINT32 i = 0; i < sch; i++) m[i * sch + i] = 1.0f; return; }
    auto pos = [](DWORD mask, DWORD bit) -> int {   /* channel index of a speaker bit, -1 if absent */
        if (!(mask & bit)) return -1;
        return __builtin_popcount(mask & (bit - 1));
    };
    if (sch == 1) {
        int l = pos(dmask, 1), r = pos(dmask, 2), c = pos(dmask, 4);
        if (l >= 0 && r >= 0) { m[l] = 1.0f; m[r] = 1.0f; }
        else if (c >= 0) m[c] = 1.0f;
        else m[0] = 1.0f;
        return;
    }
    if (dch == 1) {
        int lfe = pos(smask, 8);
        UINT32 n = sch - (lfe >= 0);
        for (UINT32 s = 0; s < sch; s++) if ((int)s != lfe) m[s] = 1.0f / n;
        return;
    }
    const float h = 0.70710678f;
    for (int bit = 0; bit < 18; bit++) {
        int s = pos(smask, 1u << bit);
        if (s < 0 || (UINT32)s >= sch) continue;
        auto put = [&](DWORD b, float g) { int d = pos(dmask, b); if (d >= 0 && (UINT32)d < dch) { m[d * sch + s] += g; return true; } return false; };
        if (put(1u << bit, 1.0f)) continue;
        switch (1u << bit) {
        case 0x4: if (!(put(1, h) | put(2, h))) put(1, 1.0f); break;                 /* center */
        case 0x8: break;                                                             /* LFE: dropped */
        case 0x10: if (!put(0x200, 1.0f)) put(1, h); break;                          /* back left */
        case 0x20: if (!put(0x400, 1.0f)) put(2, h); break;
        case 0x200: if (!put(0x10, 1.0f)) put(1, h); break;                          /* side left */
        case 0x400: if (!put(0x20, 1.0f)) put(2, h); break;
        case 0x100: if (!(put(0x10, h) | put(0x20, h))) { put(1, 0.5f); put(2, 0.5f); } break;   /* back center */
        case 0x40: put(1, 1.0f); break;
        case 0x80: put(2, 1.0f); break;
        default: break;
        }
    }
}

/* ------------------------------------------------------------------ resampler */
/* Catmull-Rom over a frame FIFO at the input rate; one history frame stays at fifo[0].
 * A starved source voice pads the FIFO with silence (`pad` frames at the tail) so its last frames,
 * which the interpolator needs two frames of lookahead for, still play and count as played;
 * the padding goes again when real data follows (bug: they waited for the next buffer, and
 * SamplesPlayed stopped short of the frames submitted after a rate change). */
struct Resampler {
    std::vector<float> fifo;   /* frames x ch */
    UINT32 frames = 0, ch = 0, pad = 0;
    double pos = 1.0;
    void reset(UINT32 c) { ch = c; fifo.assign(ch, 0.0f); frames = 1; pos = 1.0; pad = 0; }
    /* frames of the stream not played yet */
    UINT32 unplayed() const { UINT32 i = (UINT32)pos, end = frames - pad; return end > i ? end - i : 0; }
    void pad_to(UINT32 need) { if (frames < need) { UINT32 n = need - frames; push(nullptr, n); pad += n; } }
    void unpad()
    {
        if (!pad) return;
        frames -= pad; pad = 0;
        fifo.resize((size_t)frames * ch);
        if (pos > frames) pos = frames;
    }
    void push(const float *src, UINT32 n)
    {
        fifo.resize((size_t)(frames + n) * ch);
        if (src) memcpy(&fifo[(size_t)frames * ch], src, (size_t)n * ch * sizeof(float));
        else memset(&fifo[(size_t)frames * ch], 0, (size_t)n * ch * sizeof(float));
        frames += n;
    }
    float *push_space(UINT32 n) { fifo.resize((size_t)(frames + n) * ch); float *p = &fifo[(size_t)frames * ch]; frames += n; return p; }
    /* input frames needed to produce n output frames at this step */
    UINT32 need(UINT32 n, double step) const { return (UINT32)(pos + (n ? n - 1 : 0) * step) + 3; }
    /* produces up to n frames; the rest of out stays as it is (silence); returns frames produced and the
     * stream frames the read position passed (not the padding) */
    UINT32 run(float *out, UINT32 n, double step, UINT32 *consumed)
    {
        UINT32 made = 0;
        double p = pos;
        if (step == 1.0 && p == floor(p)) {   /* rates match: a copy, exact */
            UINT32 i = (UINT32)p, avail = frames > i ? frames - i : 0;
            made = n < avail ? n : avail;
            memcpy(out, &fifo[(size_t)i * ch], (size_t)made * ch * sizeof(float));
            p += made;
        } else {
            for (; made < n; made++) {
                UINT32 i = (UINT32)p;
                if (i + 2 >= frames) break;
                float t = (float)(p - i);
                const float *s0 = &fifo[(size_t)(i - 1) * ch], *s1 = s0 + ch, *s2 = s1 + ch, *s3 = s2 + ch;
                for (UINT32 c = 0; c < ch; c++) {
                    float a = s0[c], b = s1[c], cc = s2[c], d = s3[c];
                    out[(size_t)made * ch + c] = (((-0.5f * a + 1.5f * b - 1.5f * cc + 0.5f * d) * t + (a - 2.5f * b + 2.0f * cc - 0.5f * d)) * t +
                                                  (-0.5f * a + 0.5f * cc)) * t + b;
                }
                p += step;
            }
        }
        UINT32 drop = (UINT32)p - 1;   /* keep one history frame */
        if (drop > frames - 1) drop = frames - 1;
        UINT32 real_end = frames - pad, from = (UINT32)pos, to = (UINT32)p;
        if (from > real_end) from = real_end;
        if (to > real_end) to = real_end;
        if (drop) {
            memmove(fifo.data(), &fifo[(size_t)drop * ch], (size_t)(frames - drop) * ch * sizeof(float));
            frames -= drop;
            fifo.resize((size_t)frames * ch);
            if (pad > frames - 1) pad = frames - 1;   /* the history frame is never removed as padding */
        }
        pos = p - drop;
        if (consumed) *consumed = to - from;
        return made;
    }
};

/* ------------------------------------------------------------------ voices */

class Engine;
struct Voice;
struct Send {
    Voice *dst;
    UINT32 flags;
    std::vector<float> m;
    XAUDIO2_FILTER_PARAMETERS filt = { LowPassFilter, 1.0f, 1.0f };
    std::vector<Svf> fstate;
};
struct Fx {
    IXAPO *xapo;
    IXAPOParameters *params;
    bool enabled, inplace;
    UINT32 out_ch;
};
struct QBuf {
    XAUDIO2_BUFFER b;
    UINT32 total, play_end, loop_begin, loop_end, pos, loops;
    bool started, exit_loop;
    const UINT32 *dpds;   /* xWMA: decoded bytes after each packet (XAUDIO2_BUFFER_WMA; the application's memory) */
};
enum Kind { SOURCE, SUBMIX, MASTER };

struct Voice {
    Kind kind;
    Engine *e;
    IXAudio2Voice *iface;
    bool v27;
    UINT32 flags = 0, in_ch = 0, in_rate = 0, out_ch = 0, stage = 0, fx_rate = 0;
    DWORD in_mask = 0;
    float vol = 1.0f, chvol[XAUDIO2_MAX_AUDIO_CHANNELS];
    XAUDIO2_FILTER_PARAMETERS filt = { LowPassFilter, 1.0f, 1.0f };
    std::vector<Svf> fstate;
    std::vector<Send> sends;
    std::vector<Fx> fx;
    std::vector<float> in, a, b, tmp;   /* input mix (submix/master), work buffers */
    /* source voices */
    SrcFormat fmt;
    IXAudio2VoiceCallback *cb = nullptr;
    float ratio = 1.0f, max_ratio = 2.0f;
    bool started = false;
    std::deque<QBuf> q;
    std::vector<void *> flushed;   /* OnBufferEnd for these at the next pass */
    Resampler rs;
    UINT64 played = 0;
    int cached_block = -1;
    const BYTE *cached_data = nullptr;
    std::vector<float> blockbuf;
    /* compressed sources: the decoder, the decoded frames from cbase on, the next packet to decode */
    tt_xa_codec *codec = nullptr;
    std::vector<float> cache;
    UINT64 cbase = 0;
    UINT32 next_pkt = 0;
    const BYTE *cdata = nullptr;
    bool ceof = false;
    /* mastering voice */
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    HANDLE event = nullptr;
    UINT32 bufsize = 0;
    void (*free_iface)(IXAudio2Voice *) = nullptr;   /* frees the interface object (VoiceImpl subclass) */
    Voice() { for (float &v : chvol) v = 1.0f; }
};

bool sends_to(const Voice *a, const Voice *b) { for (const Send &s : a->sends) if (s.dst == b) return true; return false; }
/* whether audio from a reaches b through sends */
bool reaches(const Voice *a, const Voice *b, int depth = 0)
{
    if (a == b) return true;
    if (depth > 64) return true;   /* deeper than any acyclic graph of submixes: treat as a cycle */
    for (const Send &s : a->sends) if (reaches(s.dst, b, depth + 1)) return true;
    return false;
}

/* ------------------------------------------------------------------ engine */

UINT32 pass_frames(UINT32 rate, UINT64 pass) { return (UINT32)(((pass + 1) * rate) / 100 - (pass * rate) / 100); }

class Engine {
public:
    pthread_mutex_t lock;
    std::vector<Voice *> voices;   /* creation order */
    Voice *master = nullptr;
    std::vector<IXAudio2EngineCallback *> cbs;
    std::vector<std::pair<UINT32, std::function<void()>>> pending;   /* operation sets */
    bool v27, running = true, quit = false;
    UINT64 pass = 0;
    UINT32 glitches = 0;
    HANDLE thread = nullptr, wake = nullptr;

    explicit Engine(bool v) : v27(v)
    {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&lock, &a);
        pthread_mutexattr_destroy(&a);
        wake = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
        thread = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(
            nullptr, 0, [](void *p) WINAPI -> DWORD { ((Engine *)p)->run(); return 0; }, this, 0, nullptr);
    }
    ~Engine()
    {
        { tt::ScopedLock l(lock); quit = true; }
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(wake);
        api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(thread, 5000);
        auto close_h = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
        close_h(thread);
        while (!voices.empty()) destroy(voices.back(), true);
        close_h(wake);
        pthread_mutex_destroy(&lock);
    }

    /* runs f now, or keeps it for CommitChanges(opset) */
    template <class F> void defer(UINT32 opset, F f)
    {
        if (opset == XAUDIO2_COMMIT_NOW) f();
        else pending.emplace_back(opset, std::function<void()>(f));
    }
    HRESULT commit(UINT32 opset)
    {
        tt::ScopedLock l(lock);
        std::vector<std::pair<UINT32, std::function<void()>>> keep;
        for (auto &p : pending) {
            if (opset == 0 /* XAUDIO2_COMMIT_ALL */ || p.first == opset) p.second();
            else keep.push_back(p);
        }
        pending.swap(keep);
        return S_OK;
    }

    Voice *find(IXAudio2Voice *i)
    {
        for (Voice *v : voices) if (v->iface == i) return v;
        return nullptr;
    }
    bool used_as_output(Voice *d)
    {
        for (Voice *v : voices) for (Send &s : v->sends) if (s.dst == d) return true;
        return false;
    }
    void destroy(Voice *v, bool force);

    void run();
    void process_pass(float *out, UINT32 frames);
    void process_source(Voice *v);
    void process_mix(Voice *v);
    void mix_to_sends(Voice *v, float *buf, UINT32 frames, UINT32 ch);
    void apply_fx(Voice *v, std::vector<float> *&buf, UINT32 frames, UINT32 *ch);
    UINT32 out_rate(Voice *v) { return v->sends.empty() ? (v->kind == MASTER ? v->in_rate : v->in_rate) : v->sends[0].dst->in_rate; }
    bool decode(Voice *v, UINT32 need);
    UINT32 bytes_required(Voice *v, UINT32 need);
};

/* a mastering voice's device stream */
HRESULT open_device(Voice *v, LPCWSTR device, UINT32 ch, UINT32 rate)
{
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDevice_ *dev = nullptr;
    HRESULT hr = tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    if (hr == S_OK) hr = device && *device ? en->GetDevice(device, &dev) : en->GetDefaultAudioEndpoint(0, 0, &dev);
    if (hr == S_OK) hr = dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&v->client);
    if (dev) dev->Release();
    if (en) en->Release();
    if (hr != S_OK) return hr == (HRESULT)0x80070490 /* E_NOTFOUND */ ? E_INVALIDARG : XAUDIO2_E_DEVICE_INVALIDATED;
    WAVEFORMATEX *mix = nullptr;
    v->client->GetMixFormat(&mix);
    DWORD mask = 0;
    if (mix && mix->wFormatTag == 0xFFFE) mask = ((WAVEFORMATEXTENSIBLE *)mix)->dwChannelMask;
    v->in_ch = ch ? ch : mix ? mix->nChannels : 2;
    v->in_rate = rate ? rate : mix ? mix->nSamplesPerSec : 48000;
    v->in_mask = !ch && mask && (UINT32)__builtin_popcount(mask) == v->in_ch ? mask : default_mask(v->in_ch);
    free(mix);
    WAVEFORMATEXTENSIBLE f = {};
    f.Format.wFormatTag = 0xFFFE; f.Format.nChannels = (WORD)v->in_ch; f.Format.nSamplesPerSec = v->in_rate;
    f.Format.wBitsPerSample = 32; f.Format.nBlockAlign = (WORD)(4 * v->in_ch); f.Format.nAvgBytesPerSec = v->in_rate * 4 * v->in_ch;
    f.Format.cbSize = 22; f.wValidBitsPerSample = 32; f.dwChannelMask = v->in_mask; f.SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    v->event = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    hr = v->client->Initialize(0, 0x40000 /* EVENTCALLBACK */, 400000 /* 40 ms */, 0, &f.Format, nullptr);
    if (hr == S_OK) hr = v->client->SetEventHandle(v->event);
    if (hr == S_OK) hr = v->client->GetBufferSize(&v->bufsize);
    if (hr == S_OK) hr = v->client->GetService(IID_IAudioRenderClient_, (void **)&v->render);
    if (hr != S_OK) {
        v->client->Release(); v->client = nullptr;
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(v->event); v->event = nullptr;
        return XAUDIO2_E_DEVICE_INVALIDATED;
    }
    return S_OK;
}

void release_fx(Voice *v)
{
    for (Fx &f : v->fx) {
        f.xapo->UnlockForProcess();
        if (f.params) f.params->Release();
        f.xapo->Release();
    }
    v->fx.clear();
}

void Engine::destroy(Voice *v, bool force)
{
    tt::ScopedLock l(lock);
    if (!force && used_as_output(v)) { tt_log("xaudio2: DestroyVoice on a voice other voices still send to; ignored\n"); return; }
    if (!force && v->kind == MASTER) for (Voice *o : voices) if (o != v) { tt_log("xaudio2: DestroyVoice on the mastering voice while other voices exist; ignored\n"); return; }
    for (size_t i = 0; i < voices.size(); i++) if (voices[i] == v) { voices.erase(voices.begin() + i); break; }
    for (Voice *o : voices)   /* forced: nobody sends to it any more */
        for (size_t i = 0; i < o->sends.size(); i++) if (o->sends[i].dst == v) { o->sends.erase(o->sends.begin() + i); i--; }
    release_fx(v);
    if (v->kind == MASTER) {
        if (v->client) { v->client->Stop(); v->render->Release(); v->client->Release(); }
        if (v->event) api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(v->event);
        master = nullptr;
    }
    if (v->free_iface) v->free_iface(v->iface);
    tt_xa_codec_close(v->codec);
    delete v;
}

/* XAPO effect chain: in place when the effect allows it and keeps the channel count */
void Engine::apply_fx(Voice *v, std::vector<float> *&buf, UINT32 frames, UINT32 *ch)
{
    for (Fx &f : v->fx) {
        std::vector<float> *outb = buf == &v->a ? &v->b : &v->a;
        XAPO_PROCESS_BUFFER_PARAMETERS in = { buf->data(), 1 /* XAPO_BUFFER_VALID */, frames }, out;
        if (f.inplace && f.out_ch == *ch) out = in;
        else {
            outb->assign((size_t)frames * f.out_ch, 0.0f);
            out = { outb->data(), 1, frames };
        }
        f.xapo->Process(1, &in, 1, &out, f.enabled);
        if (out.pBuffer != in.pBuffer) buf = outb;
        *ch = f.out_ch;
    }
}

void Engine::mix_to_sends(Voice *v, float *buf, UINT32 frames, UINT32 ch)
{
    for (Send &s : v->sends) {
        Voice *d = s.dst;
        const float *src = buf;
        if (s.flags & XAUDIO2_SEND_USEFILTER) {
            v->tmp.assign(buf, buf + (size_t)frames * ch);
            run_filter(s.filt, s.fstate, v->tmp.data(), frames, ch);
            src = v->tmp.data();
        }
        UINT32 dch = d->in_ch, n = frames;
        if ((size_t)n * dch > d->in.size()) n = (UINT32)(d->in.size() / dch);
        for (UINT32 dc = 0; dc < dch; dc++) {
            const float *row = &s.m[(size_t)dc * ch];
            bool any = false;
            for (UINT32 sc = 0; sc < ch; sc++) any = any || row[sc] != 0.0f;
            if (!any) continue;
            for (UINT32 i = 0; i < n; i++) {
                float acc = 0;
                for (UINT32 sc = 0; sc < ch; sc++) acc += src[(size_t)i * ch + sc] * row[sc];
                d->in[(size_t)i * dch + dc] += acc;
            }
        }
    }
}

/* total frames of a buffer, from its byte size (xWMA: from the packet table; XMA: known once decoded) */
UINT32 buffer_frames(const SrcFormat &f, UINT32 bytes, const XAUDIO2_BUFFER_WMA *wma = nullptr)
{
    if (f.tag == WAVE_FORMAT_XMA2) return 0x7FFFFFFF;
    if (compressed(f)) return wma && wma->PacketCount ? wma->pDecodedPacketCumulativeBytes[wma->PacketCount - 1] / (2u * f.ch) : 0;
    return f.tag == 2 ? bytes / f.block * f.spb : bytes / f.block;
}

/* frames [s, s + n) of a compressed buffer into dst, decoding packets as needed; returns the frames
 * there are (fewer when the data ends first). A jump backwards (a loop, PlayBegin) or another buffer
 * restarts the decoder at the packet the table says holds frame s. */
UINT32 fetch_compressed(Voice *v, QBuf &qb, UINT32 s, UINT32 n, float *dst)
{
    const SrcFormat &f = v->fmt;
    const UINT32 ch = f.ch, pkt = packet_bytes(f), npkt = qb.b.AudioBytes / pkt;
    auto cached = [&]() { return (UINT64)(v->cache.size() / ch); };
    if (v->cdata != qb.b.pAudioData || s < v->cbase) {
        tt_xa_codec_flush(v->codec);
        UINT32 k = 0;
        if (qb.dpds) while (k + 1 < npkt && qb.dpds[k] / (2 * ch) <= s) k++;
        v->next_pkt = k;
        v->cbase = k && qb.dpds ? qb.dpds[k - 1] / (2 * ch) : 0;
        v->cache.clear();
        v->ceof = false;
        v->cdata = qb.b.pAudioData;
    }
    while (!v->ceof && s + (UINT64)n > v->cbase + cached()) {
        if (s > v->cbase) {   /* drop what has been consumed */
            UINT64 drop = s - v->cbase < cached() ? s - v->cbase : cached();
            v->cache.erase(v->cache.begin(), v->cache.begin() + (size_t)drop * ch);
            v->cbase += drop;
        }
        int r;
        if (v->next_pkt >= npkt) { tt_xa_codec_decode(v->codec, nullptr, 0, &v->cache); v->ceof = true; break; }   /* drain the decoder */
        r = tt_xa_codec_decode(v->codec, qb.b.pAudioData + (size_t)v->next_pkt * pkt, pkt, &v->cache);
        v->next_pkt++;
        if (r < 0) {
            TT_FIXME("xaudio2: undecodable packet in a compressed buffer\n");
            if (v->cb) v->cb->OnVoiceError(qb.b.pContext, (HRESULT)0x88960002 /* XAUDIO2_E_XMA_DECODER_ERROR */);
            v->ceof = true;
        }
    }
    if (s < v->cbase) return 0;
    UINT64 off = s - v->cbase, have = cached() > off ? cached() - off : 0;
    UINT32 got = (UINT32)(have < n ? have : n);
    memcpy(dst, v->cache.data() + (size_t)off * ch, (size_t)got * ch * sizeof(float));
    return got;
}

/* decodes queued data into the resampler FIFO until it holds `need` frames; makes the buffer callbacks */
bool Engine::decode(Voice *v, UINT32 need)
{
    while (v->rs.frames < need && !v->q.empty()) {
        QBuf &qb = v->q.front();
        void *ctx = qb.b.pContext;
        if (!qb.started) {
            qb.started = true;
            qb.pos = qb.b.PlayBegin;
            if (v->cb) v->cb->OnBufferStart(ctx);
        }
        bool looping = qb.b.LoopCount && !qb.exit_loop && (qb.b.LoopCount == XAUDIO2_LOOP_INFINITE || qb.loops < qb.b.LoopCount);
        UINT32 end = looping ? qb.loop_end : qb.play_end;
        if (qb.pos < end) {
            UINT32 n = need - v->rs.frames;
            if (n > end - qb.pos) n = end - qb.pos;
            float *dst = v->rs.push_space(n);
            const SrcFormat &f = v->fmt;
            const BYTE *data = qb.b.pAudioData;
            UINT32 ch = f.ch;
            if (compressed(f)) {
                UINT32 got = fetch_compressed(v, qb, qb.pos, n, dst);
                if (got < n) {   /* the data ends before the region: that is the end of the buffer */
                    v->rs.frames -= n - got;
                    v->rs.fifo.resize((size_t)v->rs.frames * ch);
                    qb.total = qb.play_end = qb.pos + got;
                    if (qb.loop_end > qb.total) qb.loop_end = qb.total;
                    if (qb.loop_begin >= qb.loop_end) qb.loop_begin = 0;
                }
                qb.pos += got;
                continue;
            }
            switch (f.tag == 2 ? 0 : f.tag == 3 ? 32 + 1 : f.bits) {
            case 8: for (UINT32 i = 0; i < n * ch; i++) dst[i] = (data[(size_t)qb.pos * ch + i] - 128) / 128.0f; break;
            case 16: { const int16_t *s = (const int16_t *)data + (size_t)qb.pos * ch; for (UINT32 i = 0; i < n * ch; i++) dst[i] = s[i] / 32768.0f; break; }
            case 24: {
                const BYTE *s = data + (size_t)qb.pos * ch * 3;
                for (UINT32 i = 0; i < n * ch; i++) dst[i] = (int32_t)((uint32_t)s[i * 3] << 8 | (uint32_t)s[i * 3 + 1] << 16 | (uint32_t)s[i * 3 + 2] << 24) / 2147483648.0f;
                break;
            }
            case 32: { const int32_t *s = (const int32_t *)data + (size_t)qb.pos * ch; for (UINT32 i = 0; i < n * ch; i++) dst[i] = s[i] / 2147483648.0f; break; }
            case 33: memcpy(dst, (const float *)data + (size_t)qb.pos * ch, (size_t)n * ch * sizeof(float)); break;
            case 0:   /* MS ADPCM, a block at a time */
                for (UINT32 i = 0; i < n;) {
                    UINT32 s = qb.pos + i, blk = s / f.spb, off = s % f.spb, k = f.spb - off;
                    if (k > n - i) k = n - i;
                    if (v->cached_block != (int)blk || v->cached_data != data) {
                        v->blockbuf.resize((size_t)f.spb * ch);
                        adpcm_decode(f, data + (size_t)blk * f.block, v->blockbuf.data());
                        v->cached_block = (int)blk; v->cached_data = data;
                    }
                    memcpy(dst + (size_t)i * ch, &v->blockbuf[(size_t)off * ch], (size_t)k * ch * sizeof(float));
                    i += k;
                }
                break;
            }
            qb.pos += n;
            continue;
        }
        if (looping) {   /* end of the loop region */
            qb.loops++;
            qb.pos = qb.loop_begin;
            if (v->cb) v->cb->OnLoopEnd(ctx);
            continue;
        }
        bool eos = qb.b.Flags & XAUDIO2_END_OF_STREAM;
        v->q.pop_front();
        v->cdata = nullptr;   /* the next buffer may reuse the memory: decode it afresh */
        if (v->cb) v->cb->OnBufferEnd(ctx);
        if (eos) {
            if (v->cb) v->cb->OnStreamEnd();
            return false;   /* the stream ends here: no data from later buffers in this pass */
        }
    }
    return true;
}

UINT32 Engine::bytes_required(Voice *v, UINT32 need)
{
    UINT64 have = v->rs.frames;
    for (QBuf &qb : v->q) {
        if (qb.b.LoopCount == XAUDIO2_LOOP_INFINITE && !qb.exit_loop) return 0;
        UINT32 pos = qb.started ? qb.pos : qb.b.PlayBegin, loops_left = qb.b.LoopCount > qb.loops ? qb.b.LoopCount - qb.loops : 0;
        if (qb.exit_loop) loops_left = 0;
        UINT64 rest = loops_left ? (UINT64)(qb.loop_end > pos ? qb.loop_end - pos : 0) + (UINT64)(loops_left - 1) * (qb.loop_end - qb.loop_begin) +
                                   (qb.play_end - qb.loop_begin)
                                 : (qb.play_end > pos ? qb.play_end - pos : 0);
        have += rest;
        if (have >= need) return 0;
    }
    UINT64 missing = need - have;
    if (compressed(v->fmt)) return (UINT32)((missing * v->fmt.avg + v->fmt.rate - 1) / v->fmt.rate);
    if (v->fmt.tag == 2) return (UINT32)((missing + v->fmt.spb - 1) / v->fmt.spb * v->fmt.block);
    return (UINT32)(missing * v->fmt.block);
}

void Engine::process_source(Voice *v)
{
    for (void *ctx : v->flushed) if (v->cb) v->cb->OnBufferEnd(ctx);
    v->flushed.clear();
    if (!v->started) return;
    UINT32 orate = out_rate(v), n = pass_frames(orate, pass), ch = v->in_ch;
    double step = (double)v->in_rate * v->ratio / orate;
    UINT32 need = v->rs.need(n, step);
    if (v->cb) v->cb->OnVoiceProcessingPassStart(bytes_required(v, need));
    if (!v->started) { if (v->cb) v->cb->OnVoiceProcessingPassEnd(); return; }   /* stopped from the callback */
    v->rs.unpad();
    bool more = decode(v, need);
    v->a.assign((size_t)n * ch, 0.0f);
    UINT32 used = 0;
    if ((!more || v->q.empty()) && v->rs.frames < need) {   /* starved or the stream ends: play out what is there, then silence */
        if (v->rs.unplayed()) v->rs.pad_to(need);
        else need = 0;   /* nothing to play: skip the work */
    }
    if (need) v->rs.run(v->a.data(), n, step, &used);
    v->played += used;
    if (!more) {   /* end of stream: its last frames played above; SamplesPlayed starts over */
        v->rs.reset(ch);
        v->played = 0;
    }
    std::vector<float> *buf = &v->a;
    UINT32 c = ch;
    if (v->flags & XAUDIO2_VOICE_USEFILTER) run_filter(v->filt, v->fstate, buf->data(), n, c);
    apply_fx(v, buf, n, &c);
    for (UINT32 i = 0; i < n; i++) for (UINT32 k = 0; k < c; k++) (*buf)[(size_t)i * c + k] *= v->vol * v->chvol[k];
    mix_to_sends(v, buf->data(), n, c);
    if (v->cb) v->cb->OnVoiceProcessingPassEnd();
}

/* submix and mastering voices: their mixed input -> filter -> effects -> volume -> rate conversion -> sends */
void Engine::process_mix(Voice *v)
{
    UINT32 n = pass_frames(v->in_rate, pass), c = v->in_ch;
    std::vector<float> *buf = &v->in;
    if (v->kind == SUBMIX && (v->flags & XAUDIO2_VOICE_USEFILTER)) run_filter(v->filt, v->fstate, buf->data(), n, c);
    apply_fx(v, buf, n, &c);
    for (UINT32 i = 0; i < n; i++) for (UINT32 k = 0; k < c; k++) (*buf)[(size_t)i * c + k] *= v->vol * v->chvol[k];
    if (v->kind == MASTER) return;
    UINT32 orate = out_rate(v);
    if (orate == v->in_rate) { mix_to_sends(v, buf->data(), n, c); return; }
    if (v->rs.ch != c) v->rs.reset(c);
    v->rs.push(buf->data(), n);
    UINT32 on = pass_frames(orate, pass);
    v->tmp.assign((size_t)on * c, 0.0f);
    std::vector<float> res((size_t)on * c, 0.0f);
    v->rs.run(res.data(), on, (double)v->in_rate / orate, nullptr);
    mix_to_sends(v, res.data(), on, c);
}

void Engine::process_pass(float *out, UINT32 frames)
{
    for (auto *cb : cbs) cb->OnProcessingPassStart();
    for (Voice *v : voices) if (v->kind != SOURCE) v->in.assign((size_t)pass_frames(v->in_rate, pass) * v->in_ch, 0.0f);
    std::vector<Voice *> list = voices;   /* callbacks may create voices */
    if (v27) std::reverse(list.begin(), list.end());   /* 2.7 processes the newest source voice first (Wine's callback-order tests) */
    for (Voice *v : list) if (v->kind == SOURCE && find(v->iface)) process_source(v);
    std::vector<Voice *> subs;
    for (Voice *v : voices) if (v->kind == SUBMIX) subs.push_back(v);
    for (size_t i = 1; i < subs.size(); i++)   /* stable sort by processing stage */
        for (size_t j = i; j > 0 && subs[j - 1]->stage > subs[j]->stage; j--) std::swap(subs[j - 1], subs[j]);
    if (v27)   /* sends within one stage (2.7): every sender before its destinations */
        for (size_t i = 0; i < subs.size(); i++)
            for (size_t j = i + 1; j < subs.size(); j++)
                if (sends_to(subs[j], subs[i])) {
                    Voice *t = subs[j];
                    subs.erase(subs.begin() + (long)j);
                    subs.insert(subs.begin() + (long)i, t);
                    j = i;   /* the senders of the voice now at i */
                }
    for (Voice *v : subs) process_mix(v);
    if (master) {
        process_mix(master);
        UINT32 c = master->out_ch ? master->out_ch : master->in_ch;
        std::vector<float> *buf = &master->in;
        if (!master->fx.empty()) buf = master->fx.back().inplace && master->fx.back().out_ch == master->in_ch ? &master->in : &master->a;
        /* the device takes in_ch channels; effects changing the count are mapped by position */
        for (UINT32 i = 0; i < frames; i++)
            for (UINT32 k = 0; k < master->in_ch; k++) {
                float s = k < c && (size_t)i * c + k < buf->size() ? (*buf)[(size_t)i * c + k] : 0.0f;
                out[(size_t)i * master->in_ch + k] = s > 1.0f ? 1.0f : s < -1.0f ? -1.0f : s;
            }
    }
    for (auto *cb : cbs) cb->OnProcessingPassEnd();
    pass++;
}

void Engine::run()
{
    tt_mmcss_scope mmcss("Audio");
    auto wait_multi = api<DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD)>("kernel32", "WaitForMultipleObjects");
    for (;;) {
        HANDLE hs[2] = { wake, nullptr };
        DWORD n = 1;
        {
            tt::ScopedLock l(lock);
            if (quit) return;
            if (master && master->event) hs[n++] = master->event;
        }
        wait_multi(n, hs, FALSE, 50);
        tt::ScopedLock l(lock);
        if (quit) return;
        if (!running || !master || !master->client) continue;
        UINT32 pad = 0;
        if (master->client->GetCurrentPadding(&pad) != S_OK) continue;
        if (pad == 0 && pass) glitches++;
        for (;;) {
            UINT32 frames = pass_frames(master->in_rate, pass);
            if (master->bufsize - pad < frames || !master) break;
            BYTE *p = nullptr;
            if (master->render->GetBuffer(frames, &p) != S_OK) break;
            process_pass((float *)p, frames);
            if (!master) break;   /* destroyed from a callback */
            master->render->ReleaseBuffer(frames, 0);
            pad += frames;
        }
    }
}

/* ------------------------------------------------------------------ voice interfaces */

HRESULT lock_fx(Voice *v, UINT32 rate)
{
    UINT32 ch = v->in_ch, maxf = rate / 100 + 2;
    for (Fx &f : v->fx) f.xapo->UnlockForProcess();
    for (Fx &f : v->fx) {
        WAVEFORMATEXTENSIBLE in = {}, out;
        in.Format.wFormatTag = 3; in.Format.nChannels = (WORD)ch; in.Format.nSamplesPerSec = rate; in.Format.wBitsPerSample = 32;
        in.Format.nBlockAlign = (WORD)(4 * ch); in.Format.nAvgBytesPerSec = rate * 4 * ch;
        out = in;
        out.Format.nChannels = (WORD)f.out_ch; out.Format.nBlockAlign = (WORD)(4 * f.out_ch); out.Format.nAvgBytesPerSec = rate * 4 * f.out_ch;
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS li = { &in.Format, maxf }, lo = { &out.Format, maxf };
        HRESULT hr = f.xapo->LockForProcess(1, &li, 1, &lo);
        if (hr != S_OK) return XAUDIO2_E_INVALID_CALL;
        ch = f.out_ch;
    }
    v->fx_rate = rate;
    return S_OK;
}

/* builds and locks an effect chain; on success it replaces v's chain */
HRESULT set_chain(Voice *v, const XAUDIO2_EFFECT_CHAIN *chain, UINT32 rate)
{
    std::vector<Fx> nfx;
    UINT32 ch = v->in_ch;
    HRESULT hr = S_OK;
    for (UINT32 i = 0; chain && i < chain->EffectCount; i++) {
        const XAUDIO2_EFFECT_DESCRIPTOR &d = chain->pEffectDescriptors[i];
        Fx f = {};
        if (!d.pEffect || !d.OutputChannels || d.OutputChannels > XAUDIO2_MAX_AUDIO_CHANNELS ||
            d.pEffect->QueryInterface(v->v27 ? IID_IXAPO27 : IID_IXAPO, (void **)&f.xapo) != S_OK || !f.xapo) { hr = XAUDIO2_E_INVALID_CALL; break; }
        XAPO_REGISTRATION_PROPERTIES *rp = nullptr;
        UINT32 fl = 0;
        if (f.xapo->GetRegistrationProperties(&rp) == S_OK && rp) { fl = rp->Flags; tt_heap_free(rp); }
        if ((fl & XAPO_FLAG_CHANNELS_MUST_MATCH) && d.OutputChannels != ch) { f.xapo->Release(); hr = XAUDIO2_E_INVALID_CALL; break; }
        f.inplace = fl & (XAPO_FLAG_INPLACE_SUPPORTED | XAPO_FLAG_INPLACE_REQUIRED);
        f.enabled = d.InitialState;
        f.out_ch = d.OutputChannels;
        if (d.pEffect->QueryInterface(v->v27 ? IID_IXAPO27Parameters : IID_IXAPOParameters, (void **)&f.params) != S_OK) f.params = nullptr;
        nfx.push_back(f);
        ch = d.OutputChannels;
    }
    if (hr != S_OK) {
        for (Fx &f : nfx) { if (f.params) f.params->Release(); f.xapo->Release(); }
        return hr;
    }
    std::vector<Fx> old;
    old.swap(v->fx);
    v->fx = nfx;
    if ((hr = lock_fx(v, rate)) != S_OK) {
        for (Fx &f : v->fx) { if (f.params) f.params->Release(); f.xapo->Release(); }
        v->fx.swap(old);
        return hr;
    }
    for (Fx &f : old) { f.xapo->UnlockForProcess(); if (f.params) f.params->Release(); f.xapo->Release(); }
    v->out_ch = ch;
    return S_OK;
}

HRESULT set_sends(Engine *e, Voice *v, const XAUDIO2_VOICE_SENDS *sends)
{
    std::vector<Send> ns;
    if (!sends) {   /* default: the mastering voice */
        if (v->kind == MASTER) return S_OK;
        if (!e->master) return XAUDIO2_E_INVALID_CALL;
        ns.push_back({ e->master, 0, {}, {}, {} });
    } else {
        if (sends->SendCount && !sends->pSends) return XAUDIO2_E_INVALID_CALL;
        if (v->kind == MASTER && sends->SendCount) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < sends->SendCount; i++) {
            Voice *d = e->find(sends->pSends[i].pOutputVoice);
            if (!d || d == v || d->kind == SOURCE) return XAUDIO2_E_INVALID_CALL;
            /* 2.8+: only to a later processing stage; 2.7 also takes the same stage, without cycles
             * (bug: 2.7 refused a submix sending to another of its stage, as the Wine tests show it allows) */
            if (v->kind == SUBMIX && d->kind == SUBMIX && (v->v27 ? d->stage < v->stage || (d->stage == v->stage && reaches(d, v)) : d->stage <= v->stage))
                return XAUDIO2_E_INVALID_CALL;
            for (Send &s : ns) if (s.dst == d) return XAUDIO2_E_INVALID_CALL;
            if (!ns.empty() && ns[0].dst->in_rate != d->in_rate) return XAUDIO2_E_INVALID_CALL;   /* one output rate */
            ns.push_back({ d, sends->pSends[i].Flags, {}, {}, {} });
        }
    }
    if (v->kind == SOURCE && (v->flags & XAUDIO2_VOICE_NOSRC) && !ns.empty() && ns[0].dst->in_rate != v->in_rate) return XAUDIO2_E_INVALID_CALL;
    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
    DWORD smask = och == v->in_ch && v->in_mask ? v->in_mask : default_mask(och);
    for (Send &s : ns) {   /* matrices of kept outputs stay */
        bool kept = false;
        for (Send &o : v->sends) if (o.dst == s.dst && o.m.size() == (size_t)och * s.dst->in_ch) { s.m = o.m; s.filt = o.filt; kept = true; }
        if (!kept) { s.m.resize((size_t)och * s.dst->in_ch); default_matrix(och, smask, s.dst->in_ch, s.dst->in_mask, s.m.data()); }
    }
    v->sends.swap(ns);
    if (v->kind == SOURCE && v->fx_rate != e->out_rate(v) && !v->fx.empty()) lock_fx(v, e->out_rate(v));
    return S_OK;
}

template <class I> class VoiceImpl : public I {
protected:
    Voice *v_;
    Engine *e() { return v_->e; }
public:
    explicit VoiceImpl(Voice *v) : v_(v) { v->iface = this; }
    Voice *voice() { return v_; }
    void WINAPI GetVoiceDetails(XAUDIO2_VOICE_DETAILS *d) override
    {
        if (!d) return;
        tt::ScopedLock l(e()->lock);
        if (v_->v27) { UINT32 *p = (UINT32 *)d; p[0] = v_->flags; p[1] = v_->in_ch; p[2] = v_->in_rate; return; }   /* 2.7: no ActiveFlags */
        d->CreationFlags = v_->flags; d->ActiveFlags = v_->flags & XAUDIO2_VOICE_USEFILTER; d->InputChannels = v_->in_ch; d->InputSampleRate = v_->in_rate;
    }
    HRESULT WINAPI SetOutputVoices(const XAUDIO2_VOICE_SENDS *sends) override { tt::ScopedLock l(e()->lock); return set_sends(e(), v_, sends); }
    HRESULT WINAPI SetEffectChain(const XAUDIO2_EFFECT_CHAIN *chain) override
    {
        tt::ScopedLock l(e()->lock);
        HRESULT hr = set_chain(v_, chain, v_->kind == SOURCE ? e()->out_rate(v_) : v_->in_rate);
        if (hr == S_OK) for (Send &s : v_->sends) {   /* the output channel count may have changed */
            if (s.m.size() != (size_t)v_->out_ch * s.dst->in_ch) {
                s.m.resize((size_t)v_->out_ch * s.dst->in_ch);
                default_matrix(v_->out_ch, default_mask(v_->out_ch), s.dst->in_ch, s.dst->in_mask, s.m.data());
            }
        }
        return hr;
    }
    HRESULT WINAPI EnableEffect(UINT32 i, UINT32 opset) override { return enable(i, true, opset); }
    HRESULT WINAPI DisableEffect(UINT32 i, UINT32 opset) override { return enable(i, false, opset); }
    void WINAPI GetEffectState(UINT32 i, BOOL *en) override
    {
        tt::ScopedLock l(e()->lock);
        if (en && i < v_->fx.size()) *en = v_->fx[i].enabled;
    }
    HRESULT WINAPI SetEffectParameters(UINT32 i, const void *p, UINT32 size, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        if (i >= v_->fx.size() || !v_->fx[i].params) return XAUDIO2_E_INVALID_CALL;
        std::vector<BYTE> copy((const BYTE *)p, (const BYTE *)p + size);
        Voice *v = v_;
        e()->defer(opset, [v, i, copy]() { if (i < v->fx.size() && v->fx[i].params) v->fx[i].params->SetParameters(copy.data(), (UINT32)copy.size()); });
        return S_OK;
    }
    HRESULT WINAPI GetEffectParameters(UINT32 i, void *p, UINT32 size) override
    {
        tt::ScopedLock l(e()->lock);
        if (i >= v_->fx.size() || !v_->fx[i].params) return XAUDIO2_E_INVALID_CALL;
        v_->fx[i].params->GetParameters(p, size);
        return S_OK;
    }
    HRESULT WINAPI SetFilterParameters(const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        if (v_->kind == MASTER || !(v_->flags & XAUDIO2_VOICE_USEFILTER) || !filter_ok(p, v_->v27)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_FILTER_PARAMETERS f = *p;
        Voice *v = v_;
        e()->defer(opset, [v, f]() { v->filt = f; });
        return S_OK;
    }
    void WINAPI GetFilterParameters(XAUDIO2_FILTER_PARAMETERS *p) override { tt::ScopedLock l(e()->lock); if (p) *p = v_->filt; }
    HRESULT WINAPI SetOutputFilterParameters(IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        Send *s = find_send(dst);
        if (!s || !(s->flags & XAUDIO2_SEND_USEFILTER) || !filter_ok(p, v_->v27)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_FILTER_PARAMETERS f = *p;
        Voice *v = v_, *d = s->dst;
        e()->defer(opset, [v, d, f]() { for (Send &x : v->sends) if (x.dst == d) x.filt = f; });
        return S_OK;
    }
    void WINAPI GetOutputFilterParameters(IXAudio2Voice *dst, XAUDIO2_FILTER_PARAMETERS *p) override
    {
        tt::ScopedLock l(e()->lock);
        Send *s = find_send(dst);
        if (s && p) *p = s->filt;
    }
    HRESULT WINAPI SetVolume(float vol, UINT32 opset) override
    {
        if (!(fabsf(vol) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e()->lock);
        Voice *v = v_;
        e()->defer(opset, [v, vol]() { v->vol = vol; });
        return S_OK;
    }
    void WINAPI GetVolume(float *vol) override { tt::ScopedLock l(e()->lock); if (vol) *vol = v_->vol; }
    HRESULT WINAPI SetChannelVolumes(UINT32 n, const float *vols, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        UINT32 ch = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (!v_->v27 && (n != ch || !vols)) return XAUDIO2_E_INVALID_CALL;   /* 2.7 does not check */
        if (!vols || n > XAUDIO2_MAX_AUDIO_CHANNELS) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < n; i++) if (!(fabsf(vols[i]) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        std::vector<float> c(vols, vols + n);
        Voice *v = v_;
        e()->defer(opset, [v, c]() { memcpy(v->chvol, c.data(), c.size() * sizeof(float)); });
        return S_OK;
    }
    void WINAPI GetChannelVolumes(UINT32 n, float *vols) override
    {
        tt::ScopedLock l(e()->lock);
        if (vols && n <= XAUDIO2_MAX_AUDIO_CHANNELS) memcpy(vols, v_->chvol, n * sizeof(float));
    }
    HRESULT WINAPI SetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, const float *m, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        Send *s = find_send(dst);
        UINT32 och = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (!s || !m || sch != och || dch != s->dst->in_ch) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < sch * dch; i++) if (!(fabsf(m[i]) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        std::vector<float> mm(m, m + sch * dch);
        Voice *v = v_, *d = s->dst;
        e()->defer(opset, [v, d, mm]() { for (Send &x : v->sends) if (x.dst == d && x.m.size() == mm.size()) x.m = mm; });
        return S_OK;
    }
    void WINAPI GetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, float *m) override
    {
        tt::ScopedLock l(e()->lock);
        Send *s = find_send(dst);
        if (s && m && s->m.size() == (size_t)sch * dch) memcpy(m, s->m.data(), s->m.size() * sizeof(float));
    }
    void WINAPI DestroyVoice() override
    {
        Engine *en = e();
        tt::ScopedLock l(en->lock);
        if (!en->find(this)) return;
        en->destroy(v_, false);   /* frees this object too, unless the voice must stay */
    }
protected:
    HRESULT enable(UINT32 i, bool on, UINT32 opset)
    {
        tt::ScopedLock l(e()->lock);
        if (i >= v_->fx.size()) return XAUDIO2_E_INVALID_CALL;
        Voice *v = v_;
        e()->defer(opset, [v, i, on]() { if (i < v->fx.size()) v->fx[i].enabled = on; });
        return S_OK;
    }
    /* dst NULL: the only output */
    Send *find_send(IXAudio2Voice *dst)
    {
        if (!dst) return v_->sends.size() == 1 ? &v_->sends[0] : nullptr;
        for (Send &s : v_->sends) if (s.dst->iface == dst) return &s;
        return nullptr;
    }
};

template <class I> class SourceVoiceT : public VoiceImpl<I> {
protected:
    using VoiceImpl<I>::v_;
    using VoiceImpl<I>::e;
    void get_state(XAUDIO2_VOICE_STATE *st, UINT32 flags)
    {
        if (!st) return;
        tt::ScopedLock l(e()->lock);
        st->pCurrentBufferContext = v_->q.empty() ? nullptr : v_->q.front().b.pContext;
        st->BuffersQueued = (UINT32)v_->q.size();
        if (!(flags & XAUDIO2_VOICE_NOSAMPLESPLAYED)) st->SamplesPlayed = v_->played;
    }
public:
    using VoiceImpl<I>::VoiceImpl;
    HRESULT WINAPI Start(UINT32 flags, UINT32 opset) override
    {
        if (flags) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e()->lock);
        Voice *v = v_;
        e()->defer(opset, [v]() { v->started = true; });
        return S_OK;
    }
    HRESULT WINAPI Stop(UINT32 flags, UINT32 opset) override
    {
        if (flags & ~XAUDIO2_PLAY_TAILS) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e()->lock);
        Voice *v = v_;
        e()->defer(opset, [v]() { v->started = false; });
        return S_OK;
    }
    HRESULT WINAPI SubmitSourceBuffer(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma) override
    {
        if (!b || !b->pAudioData || !b->AudioBytes || b->AudioBytes > 0x80000000u || (b->Flags & ~XAUDIO2_END_OF_STREAM)) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e()->lock);
        const SrcFormat &f = v_->fmt;
        bool xwma = f.tag == WAVE_FORMAT_WMAUDIO2 || f.tag == WAVE_FORMAT_WMAUDIO3;
        if (!!wma != xwma) return XAUDIO2_E_INVALID_CALL;   /* the packet table comes with xWMA buffers, and only with them */
        if (v_->q.size() >= XAUDIO2_MAX_QUEUED_BUFFERS || b->AudioBytes % (compressed(f) ? packet_bytes(f) : f.block)) return XAUDIO2_E_INVALID_CALL;
        if (wma) {
            if (!wma->pDecodedPacketCumulativeBytes || wma->PacketCount != b->AudioBytes / f.block) return XAUDIO2_E_INVALID_CALL;
            for (UINT32 i = 0; i < wma->PacketCount; i++)
                if ((i && wma->pDecodedPacketCumulativeBytes[i] < wma->pDecodedPacketCumulativeBytes[i - 1]) ||
                    wma->pDecodedPacketCumulativeBytes[i] % (2u * f.ch)) return XAUDIO2_E_INVALID_CALL;
        }
        if (f.tag == WAVE_FORMAT_XMA2 && (b->PlayBegin % 128 || b->PlayLength % 128 || b->LoopBegin % 128 || b->LoopLength % 128))
            return XAUDIO2_E_INVALID_CALL;   /* XMA regions are whole 128-sample blocks */
        QBuf q = {};
        q.b = *b;
        q.dpds = wma ? wma->pDecodedPacketCumulativeBytes : nullptr;
        q.total = buffer_frames(f, b->AudioBytes, wma);
        q.play_end = b->PlayLength ? b->PlayBegin + b->PlayLength : q.total;
        if (b->PlayBegin >= q.total || q.play_end > q.total || q.play_end <= b->PlayBegin) return XAUDIO2_E_INVALID_CALL;
        if (b->LoopCount) {
            if (b->LoopCount > XAUDIO2_MAX_LOOP_COUNT && b->LoopCount != XAUDIO2_LOOP_INFINITE) return XAUDIO2_E_INVALID_CALL;
            q.loop_begin = b->LoopBegin;
            q.loop_end = b->LoopLength ? b->LoopBegin + b->LoopLength : q.play_end;
            if (!v_->v27 && (q.loop_begin >= q.play_end || q.loop_end > q.play_end || q.loop_end <= b->PlayBegin)) return XAUDIO2_E_INVALID_CALL;
            if (q.loop_end > q.total || q.loop_begin >= q.loop_end) return XAUDIO2_E_INVALID_CALL;
            /* 2.7 takes regions 2.8 refuses: a loop ending after PlayEnd plays to LoopEnd, loops, then
             * ends at PlayEnd; a loop ending before PlayBegin is never reached (bug: it looped back
             * from PlayBegin) */
            if (v_->v27 && q.loop_end <= b->PlayBegin) { q.b.LoopCount = 0; q.loop_begin = q.loop_end = 0; }
        } else if (!v_->v27 && (b->LoopBegin || b->LoopLength)) return XAUDIO2_E_INVALID_CALL;
        v_->q.push_back(q);
        return S_OK;
    }
    HRESULT WINAPI FlushSourceBuffers() override
    {
        tt::ScopedLock l(e()->lock);
        size_t keep = v_->started && !v_->q.empty() && v_->q.front().started ? 1 : 0;   /* a running voice keeps the buffer it plays */
        while (v_->q.size() > keep) { v_->flushed.push_back(v_->q.back().b.pContext); v_->q.pop_back(); }
        std::vector<void *> order(v_->flushed.rbegin(), v_->flushed.rend());   /* in queue order */
        v_->flushed.swap(order);
        if (!keep) { v_->rs.reset(v_->in_ch); v_->cdata = nullptr; }
        return S_OK;
    }
    HRESULT WINAPI Discontinuity() override
    {
        tt::ScopedLock l(e()->lock);
        if (!v_->q.empty()) v_->q.back().b.Flags |= XAUDIO2_END_OF_STREAM;
        return S_OK;
    }
    HRESULT WINAPI ExitLoop(UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        Voice *v = v_;
        e()->defer(opset, [v]() { if (!v->q.empty()) v->q.front().exit_loop = true; });
        return S_OK;
    }
    HRESULT WINAPI SetFrequencyRatio(float r, UINT32 opset) override
    {
        tt::ScopedLock l(e()->lock);
        if (v_->flags & XAUDIO2_VOICE_NOPITCH) return XAUDIO2_E_INVALID_CALL;
        if (!(r >= XAUDIO2_MIN_FREQ_RATIO)) r = XAUDIO2_MIN_FREQ_RATIO;
        if (r > v_->max_ratio) r = v_->max_ratio;
        Voice *v = v_;
        e()->defer(opset, [v, r]() { v->ratio = r; });
        return S_OK;
    }
    void WINAPI GetFrequencyRatio(float *r) override { tt::ScopedLock l(e()->lock); if (r) *r = v_->ratio; }
    HRESULT WINAPI SetSourceSampleRate(UINT32 rate) override
    {
        tt::ScopedLock l(e()->lock);
        if (rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE) return XAUDIO2_E_INVALID_CALL;
        if (!v_->v27 && !v_->q.empty()) return XAUDIO2_E_INVALID_CALL;   /* 2.8+: only with no buffers queued */
        v_->in_rate = v_->fmt.rate = rate;
        return S_OK;
    }
};
class SourceVoice final : public SourceVoiceT<IXAudio2SourceVoice> {
public:
    using SourceVoiceT::SourceVoiceT;
    void WINAPI GetState(XAUDIO2_VOICE_STATE *st, UINT32 flags) override { get_state(st, flags); }
};
/* bug: 2.7 voices used the 2.8 GetState, which on i386 popped an argument more than 2.7 callers pass */
class SourceVoice27 final : public SourceVoiceT<IXAudio2SourceVoice27> {
public:
    using SourceVoiceT::SourceVoiceT;
    void WINAPI GetState(XAUDIO2_VOICE_STATE *st) override { get_state(st, 0); }
};
class SubmixVoice final : public VoiceImpl<IXAudio2SubmixVoice> { public: using VoiceImpl::VoiceImpl; };
class MasteringVoice final : public VoiceImpl<IXAudio2MasteringVoice> {
public:
    using VoiceImpl::VoiceImpl;
    HRESULT WINAPI GetChannelMask(DWORD *mask) override
    {
        if (!mask) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e()->lock);
        *mask = v_->in_mask;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IXAudio2 */

class Core {
public:
    Engine *e;
    explicit Core(bool v27) : e(new Engine(v27)) {}
    ~Core() { delete e; }

    HRESULT register_cb(IXAudio2EngineCallback *cb)
    {
        if (!cb) return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e->lock);
        for (auto *c : e->cbs) if (c == cb) return S_OK;
        e->cbs.push_back(cb);
        return S_OK;
    }
    void unregister_cb(IXAudio2EngineCallback *cb)
    {
        tt::ScopedLock l(e->lock);
        for (size_t i = 0; i < e->cbs.size(); i++) if (e->cbs[i] == cb) { e->cbs.erase(e->cbs.begin() + i); break; }
    }
    HRESULT create_source(IXAudio2SourceVoice **out, const WAVEFORMATEX *wf, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                          const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out || !wf) return XAUDIO2_E_INVALID_CALL;
        *out = nullptr;
        if (flags & ~(XAUDIO2_VOICE_NOPITCH | XAUDIO2_VOICE_NOSRC | XAUDIO2_VOICE_USEFILTER | XAUDIO2_VOICE_MUSIC)) return XAUDIO2_E_INVALID_CALL;
        if (!(max_ratio >= XAUDIO2_MIN_FREQ_RATIO && max_ratio <= XAUDIO2_MAX_FREQ_RATIO)) return XAUDIO2_E_INVALID_CALL;
        Voice *v = new Voice();
        if (!parse_src_format(wf, &v->fmt)) { delete v; return XAUDIO2_E_INVALID_CALL; }
        if (compressed(v->fmt)) {
            const SrcFormat &f = v->fmt;
            v->codec = tt_xa_codec_open(f.tag, f.ch, f.rate, f.block, f.avg, f.bits, f.mask, f.extra.data(), (unsigned)f.extra.size());
            if (!v->codec) { delete v; return XAUDIO2_E_INVALID_CALL; }
        }
        tt::ScopedLock l(e->lock);
        v->kind = SOURCE; v->e = e; v->v27 = e->v27; v->flags = flags; v->cb = cb; v->max_ratio = max_ratio;
        v->in_ch = v->out_ch = v->fmt.ch; v->in_rate = v->fmt.rate; v->in_mask = v->fmt.mask;
        v->rs.reset(v->in_ch);
        IXAudio2SourceVoice *impl;
        if (v->v27) {   /* the same layout up to GetState: handed out through the 2.8 type */
            impl = reinterpret_cast<IXAudio2SourceVoice *>(static_cast<IXAudio2SourceVoice27 *>(new SourceVoice27(v)));
            v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SourceVoice27 *>(i); };
        } else {
            impl = new SourceVoice(v);
            v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SourceVoice *>(i); };
        }
        e->voices.push_back(v);
        HRESULT hr = set_sends(e, v, sends);
        if (hr == S_OK) hr = set_chain(v, chain, e->out_rate(v));
        if (hr == S_OK && v->out_ch != v->in_ch) set_sends(e, v, sends);
        if (hr != S_OK) { e->destroy(v, true); return hr; }
        *out = impl;
        return S_OK;
    }
    HRESULT create_submix(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                          const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out) return XAUDIO2_E_INVALID_CALL;
        *out = nullptr;
        if (!ch || ch > XAUDIO2_MAX_AUDIO_CHANNELS || rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE ||
            (flags & ~XAUDIO2_VOICE_USEFILTER))
            return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e->lock);
        Voice *v = new Voice();
        v->kind = SUBMIX; v->e = e; v->v27 = e->v27; v->flags = flags; v->stage = stage;
        v->in_ch = v->out_ch = ch; v->in_rate = rate; v->in_mask = default_mask(ch);
        auto *impl = new SubmixVoice(v);
        v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SubmixVoice *>(i); };
        e->voices.push_back(v);
        HRESULT hr = set_chain(v, chain, rate);
        if (hr == S_OK) hr = set_sends(e, v, sends);
        if (hr != S_OK) { e->destroy(v, true); return hr; }
        *out = impl;
        return S_OK;
    }
    HRESULT create_master(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device, const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out) return XAUDIO2_E_INVALID_CALL;
        *out = nullptr;
        if (ch > XAUDIO2_MAX_AUDIO_CHANNELS || (rate && (rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE)) || flags)
            return XAUDIO2_E_INVALID_CALL;
        tt::ScopedLock l(e->lock);
        if (e->master) return XAUDIO2_E_INVALID_CALL;   /* one mastering voice per engine */
        Voice *v = new Voice();
        v->kind = MASTER; v->e = e; v->v27 = e->v27;
        HRESULT hr = open_device(v, device, ch, rate);
        if (hr != S_OK) { delete v; return hr; }
        v->out_ch = v->in_ch;
        auto *impl = new MasteringVoice(v);
        v->free_iface = [](IXAudio2Voice *i) { delete static_cast<MasteringVoice *>(i); };
        e->voices.push_back(v);
        e->master = v;
        hr = set_chain(v, chain, v->in_rate);
        if (hr != S_OK) { e->destroy(v, true); return hr; }
        if (e->running) v->client->Start();
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(e->wake);
        *out = impl;
        return S_OK;
    }
    HRESULT start()
    {
        tt::ScopedLock l(e->lock);
        if (!e->running && e->master) e->master->client->Start();
        e->running = true;
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(e->wake);
        return S_OK;
    }
    void stop()
    {
        tt::ScopedLock l(e->lock);
        if (e->running && e->master) e->master->client->Stop();
        e->running = false;
    }
    void perf(XAUDIO2_PERFORMANCE_DATA *p)
    {
        if (!p) return;
        tt::ScopedLock l(e->lock);
        memset(p, 0, sizeof *p);
        for (Voice *v : e->voices) {
            if (v->kind == SOURCE) { p->TotalSourceVoiceCount++; if (v->started) p->ActiveSourceVoiceCount++; }
            if (v->kind == SUBMIX) p->ActiveSubmixVoiceCount++;
            if (v->kind != MASTER && !v->sends.empty()) p->ActiveMatrixMixCount++;
            if (v->kind == SOURCE && v->started && (v->in_rate != e->out_rate(v) || v->ratio != 1.0f)) p->ActiveResamplerCount++;
        }
        p->GlitchesSinceEngineStarted = e->glitches;
        if (e->master) p->CurrentLatencyInSamples = e->master->bufsize;
        p->MinimumCyclesPerQuantum = p->MaximumCyclesPerQuantum = 1;
    }
};

class XAudio2Ext;
class XAudio2 final : public tt::Com<XAudio2, IXAudio2> {
    Core c_;
    bool v28_;
public:
    explicit XAudio2(bool v28) : c_(false), v28_(v28) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI RegisterForCallbacks(IXAudio2EngineCallback *cb) override { return c_.register_cb(cb); }
    void WINAPI UnregisterForCallbacks(IXAudio2EngineCallback *cb) override { c_.unregister_cb(cb); }
    HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                                     const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_source(out, fmt, flags, max_ratio, cb, sends, chain); }
    HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                                     const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_submix(out, ch, rate, flags, stage, sends, chain); }
    HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device,
                                        const XAUDIO2_EFFECT_CHAIN *chain, int) override
    { return c_.create_master(out, ch, rate, flags, device, chain); }
    HRESULT WINAPI StartEngine() override { return c_.start(); }
    void WINAPI StopEngine() override { c_.stop(); }
    HRESULT WINAPI CommitChanges(UINT32 opset) override { return c_.e->commit(opset); }
    void WINAPI GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *p) override { c_.perf(p); }
    void WINAPI SetDebugConfiguration(const void *, void *) override {}
};
/* IXAudio2Extension (2.9): a tear-off */
class XAudio2Ext final : public tt::Com<XAudio2Ext, IXAudio2Extension> {
    XAudio2 *x_;
public:
    explicit XAudio2Ext(XAudio2 *x) : x_(x) { x_->AddRef(); }
    ~XAudio2Ext() { x_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IXAudio2Extension) { AddRef(); *out = this; return S_OK; }
        return x_->QueryInterface(iid, out);
    }
    void WINAPI GetProcessingQuantum(UINT32 *num, UINT32 *den) override { if (num) *num = 1; if (den) *den = 100; }
    void WINAPI GetProcessor(UINT32 *p) override { if (p) *p = 1; }
};
HRESULT WINAPI XAudio2::QueryInterface(const GUID &iid, void **out)
{
    if (out && !v28_ && iid == IID_IXAudio2Extension) { *out = static_cast<IXAudio2Extension *>(new XAudio2Ext(this)); return S_OK; }
    return qi(iid, out, { v28_ ? &IID_IXAudio2_28 : &IID_IXAudio2_29 });
}

UINT32 render_count()
{
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDeviceCollection_ *col = nullptr;
    UINT n = 0;
    if (tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en) == S_OK && en->EnumAudioEndpoints(0, 1, &col) == S_OK) {
        col->GetCount(&n);
        col->Release();
    }
    if (en) en->Release();
    return n;
}

class XAudio27 final : public tt::Com<XAudio27, IXAudio27> {
    Core c_;
    bool initialized_ = false;
public:
    XAudio27() : c_(true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IXAudio2_27 }); }
    HRESULT WINAPI GetDeviceCount(UINT32 *n) override
    {
        if (!n) return E_INVALIDARG;
        *n = render_count();
        return S_OK;
    }
    HRESULT WINAPI GetDeviceDetails(UINT32 index, XAUDIO2_DEVICE_DETAILS *d) override
    {
        if (!d) return E_INVALIDARG;
        IMMDeviceEnumerator_ *en = nullptr;
        IMMDeviceCollection_ *col = nullptr;
        IMMDevice_ *dev = nullptr, *def = nullptr;
        HRESULT hr = tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
        if (hr == S_OK) hr = en->EnumAudioEndpoints(0, 1, &col);
        if (hr == S_OK && col->Item(index, &dev) != S_OK) hr = E_INVALIDARG;
        if (hr == S_OK) {
            memset(d, 0, sizeof *d);
            WCHAR *id = nullptr, *defid = nullptr;
            dev->GetId(&id);
            if (id) { for (int i = 0; id[i] && i < 255; i++) d->DeviceID[i] = id[i]; }
            IPropertyStore_ *ps = nullptr;
            if (dev->OpenPropertyStore(0, &ps) == S_OK) {
                PROPVARIANT v = {};
                if (ps->GetValue(PROPERTYKEY{ FMTID_Device_, 14 }, &v) == S_OK && v.vt == VT_LPWSTR && v.pwszVal) {
                    for (int i = 0; v.pwszVal[i] && i < 255; i++) d->DisplayName[i] = v.pwszVal[i];
                    free(v.pwszVal);
                }
                ps->Release();
            }
            if (en->GetDefaultAudioEndpoint(0, 0, &def) == S_OK) {
                def->GetId(&defid);
                def->Release();
            }
            d->Role = id && defid && tt_wcslen(id) == tt_wcslen(defid) && !memcmp(id, defid, tt_wcslen(id) * 2) ? 0xF /* GlobalDefaultDevice */ : 0;
            free(id); free(defid);
            IAudioClient_ *ac = nullptr;
            WAVEFORMATEX *mix = nullptr;
            if (dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&ac) == S_OK) {
                if (ac->GetMixFormat(&mix) == S_OK && mix) {
                    memcpy(&d->OutputFormat, mix, mix->wFormatTag == 0xFFFE ? sizeof(WAVEFORMATEXTENSIBLE) : sizeof(WAVEFORMATEX));
                    free(mix);
                }
                ac->Release();
            }
        }
        if (dev) dev->Release();
        if (col) col->Release();
        if (en) en->Release();
        return hr;
    }
    HRESULT WINAPI Initialize(UINT32 flags, UINT32) override
    {
        if (flags & ~XAUDIO2_DEBUG_ENGINE) return E_INVALIDARG;
        initialized_ = true;
        return S_OK;
    }
    HRESULT WINAPI RegisterForCallbacks(IXAudio2EngineCallback *cb) override { return c_.register_cb(cb); }
    void WINAPI UnregisterForCallbacks(IXAudio2EngineCallback *cb) override { c_.unregister_cb(cb); }
    HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                                     const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_source(out, fmt, flags, max_ratio, cb, sends, chain); }
    HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                                     const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_submix(out, ch, rate, flags, stage, sends, chain); }
    HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 index,
                                        const XAUDIO2_EFFECT_CHAIN *chain) override
    {
        if (!initialized_) return XAUDIO2_E_INVALID_CALL;
        WCHAR id[256] = {};
        if (index) {   /* a device by its index in GetDeviceDetails order */
            XAUDIO2_DEVICE_DETAILS d;
            if (GetDeviceDetails(index, &d) != S_OK) return E_INVALIDARG;
            memcpy(id, d.DeviceID, sizeof id);
        }
        return c_.create_master(out, ch, rate, flags, index ? id : nullptr, chain);
    }
    HRESULT WINAPI StartEngine() override { return c_.start(); }
    void WINAPI StopEngine() override { c_.stop(); }
    HRESULT WINAPI CommitChanges(UINT32 opset) override { return c_.e->commit(opset); }
    void WINAPI GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *p) override { c_.perf(p); }
    void WINAPI SetDebugConfiguration(const void *, void *) override {}
};

/* ------------------------------------------------------------------ builtin XAPOs */

struct XAUDIO2FX_VOLUMEMETER_LEVELS { float *pPeakLevels, *pRMSLevels; UINT32 ChannelCount; };
#pragma pack(push, 1)
struct XAUDIO2FX_REVERB_PARAMETERS27 {
    float WetDryMix; UINT32 ReflectionsDelay; BYTE ReverbDelay, RearDelay, PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight,
        EarlyDiffusion, LateDiffusion, LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF, ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
};
struct XAUDIO2FX_REVERB_PARAMETERS {
    float WetDryMix; UINT32 ReflectionsDelay; BYTE ReverbDelay, RearDelay, SideDelay, PositionLeft, PositionRight, PositionMatrixLeft,
        PositionMatrixRight, EarlyDiffusion, LateDiffusion, LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF, ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
};
#pragma pack(pop)
static_assert(sizeof(XAUDIO2FX_REVERB_PARAMETERS27) == 52 && sizeof(XAUDIO2FX_REVERB_PARAMETERS) == 57);

/* common XAPO base: registration, format checks, locking; Derived implements process() */
template <class D> class XapoBase : public tt::Com<D, IXAPO> {
protected:
    UINT32 in_ch_ = 0, out_ch_ = 0, rate_ = 0, max_frames_ = 0;
    bool locked_ = false;
    GUID clsid_;
    const char *name_;
    UINT32 flags_;
public:
    XapoBase(const GUID &clsid, const char *name, UINT32 flags) : clsid_(clsid), name_(name), flags_(flags) {}
    HRESULT WINAPI GetRegistrationProperties(XAPO_REGISTRATION_PROPERTIES **out) override
    {
        if (!out) return E_POINTER;
        auto *p = (XAPO_REGISTRATION_PROPERTIES *)tt_heap_alloc(sizeof(XAPO_REGISTRATION_PROPERTIES), true);
        p->clsid = clsid_;
        for (int i = 0; name_[i] && i < 255; i++) p->FriendlyName[i] = (WCHAR)name_[i];
        p->MajorVersion = 1; p->Flags = flags_;
        p->MinInputBufferCount = p->MaxInputBufferCount = p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
        *out = p;
        return S_OK;
    }
    static bool float_fmt(const WAVEFORMATEX *f)
    {
        if (!f || f->wBitsPerSample != 32) return false;
        if (f->wFormatTag == 3) return true;
        return f->wFormatTag == 0xFFFE && f->cbSize >= 22 && ((const WAVEFORMATEXTENSIBLE *)f)->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    }
    HRESULT WINAPI IsInputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *in, WAVEFORMATEX **supported) override
    {
        if (supported) *supported = nullptr;
        return float_fmt(in) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI IsOutputFormatSupported(const WAVEFORMATEX *, const WAVEFORMATEX *out, WAVEFORMATEX **supported) override
    {
        if (supported) *supported = nullptr;
        return float_fmt(out) ? S_OK : XAPO_E_FORMAT_UNSUPPORTED;
    }
    HRESULT WINAPI Initialize(const void *, UINT32) override { return S_OK; }
    HRESULT WINAPI LockForProcess(UINT32 nin, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 nout, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out) override
    {
        if (nin != 1 || nout != 1 || !in || !out || !float_fmt(in->pFormat) || !float_fmt(out->pFormat)) return E_INVALIDARG;
        if (in->pFormat->nSamplesPerSec != out->pFormat->nSamplesPerSec) return E_INVALIDARG;
        in_ch_ = in->pFormat->nChannels; out_ch_ = out->pFormat->nChannels; rate_ = in->pFormat->nSamplesPerSec; max_frames_ = in->MaxFrameCount;
        if ((flags_ & XAPO_FLAG_CHANNELS_MUST_MATCH) && in_ch_ != out_ch_) return E_INVALIDARG;
        locked_ = true;
        static_cast<D *>(this)->locked();
        return S_OK;
    }
    void WINAPI UnlockForProcess() override { locked_ = false; }
    void WINAPI Reset() override { static_cast<D *>(this)->locked(); }
    UINT32 WINAPI CalcInputFrames(UINT32 n) override { return n; }
    UINT32 WINAPI CalcOutputFrames(UINT32 n) override { return n; }
};

/* the IXAPOParameters side of a builtin effect (tear-off) */
template <class D> class XapoParams final : public tt::Com<XapoParams<D>, IXAPOParameters> {
    D *d_;
public:
    explicit XapoParams(D *d) : d_(d) { d_->AddRef(); }
    ~XapoParams() { d_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IXAPOParameters || iid == IID_IXAPO27Parameters)) { this->AddRef(); *out = this; return S_OK; }
        return d_->QueryInterface(iid, out);
    }
    void WINAPI SetParameters(const void *p, UINT32 n) override { d_->set_params(p, n); }
    void WINAPI GetParameters(void *p, UINT32 n) override { d_->get_params(p, n); }
};

class VolumeMeter final : public XapoBase<VolumeMeter> {
    float peak_[XAUDIO2_MAX_AUDIO_CHANNELS] = {}, rms_[XAUDIO2_MAX_AUDIO_CHANNELS] = {};
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
public:
    VolumeMeter(const GUID &clsid) : XapoBase(clsid, "AudioVolumeMeter", XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_REQUIRED) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IXAPOParameters || iid == IID_IXAPO27Parameters)) { *out = static_cast<IXAPOParameters *>(new XapoParams<VolumeMeter>(this)); return S_OK; }
        return qi(iid, out, { &IID_IXAPO, &IID_IXAPO27 });
    }
    void locked() { tt::ScopedLock l(lock_); memset(peak_, 0, sizeof peak_); memset(rms_, 0, sizeof rms_); }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (out && in && out->pBuffer != in->pBuffer) memcpy(out->pBuffer, in->pBuffer, (size_t)in->ValidFrameCount * in_ch_ * sizeof(float));
        if (out && in) { out->ValidFrameCount = in->ValidFrameCount; out->BufferFlags = in->BufferFlags; }
        if (!enabled || !in) return;
        const float *s = (const float *)in->pBuffer;
        UINT32 n = in->ValidFrameCount;
        tt::ScopedLock l(lock_);
        for (UINT32 c = 0; c < in_ch_ && c < XAUDIO2_MAX_AUDIO_CHANNELS; c++) {
            float pk = 0; double e = 0;
            for (UINT32 i = 0; i < n; i++) { float x = fabsf(s[i * in_ch_ + c]); if (x > pk) pk = x; e += (double)x * x; }
            peak_[c] = pk; rms_[c] = n ? (float)sqrt(e / n) : 0.0f;
        }
    }
    void set_params(const void *, UINT32) {}
    void get_params(void *p, UINT32 n)
    {
        if (!p || n < (TT_64 ? 20u : 12u)) return;   /* the SDK packs XAUDIO2FX_VOLUMEMETER_LEVELS: 20 bytes on x86-64, 12 on x86 */
        auto *lv = (XAUDIO2FX_VOLUMEMETER_LEVELS *)p;
        tt::ScopedLock l(lock_);
        UINT32 ch = lv->ChannelCount < in_ch_ ? lv->ChannelCount : in_ch_;
        if (lv->pPeakLevels) memcpy(lv->pPeakLevels, peak_, ch * sizeof(float));
        if (lv->pRMSLevels) memcpy(lv->pRMSLevels, rms_, ch * sizeof(float));
    }
};

/* a Schroeder/Freeverb reverb: 8 damped combs and 4 allpasses per output side, tuned by the
 * documented parameters (decay time, room size, diffusion, high-frequency damping, gains, mix) */
class Reverb final : public XapoBase<Reverb> {
    struct Line { std::vector<float> d; size_t i = 0; float store = 0; };
    Line comb_[2][8], ap_[2][4];
    XAUDIO2FX_REVERB_PARAMETERS p_;
    float fb_[8] = {}, damp_ = 0.2f, wet_ = 0.0f, dry_ = 1.0f;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool v27_;
    void tune()
    {
        float rs = 0.4f + 0.6f * (p_.RoomSize > 0 ? (p_.RoomSize > 100 ? 1.0f : p_.RoomSize / 100.0f) : 0.0f);
        static const int lens[8] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 }, aps[4] = { 556, 441, 341, 225 };
        float scale = rate_ ? rate_ / 44100.0f : 1.0f;
        for (int s = 0; s < 2; s++) {
            for (int k = 0; k < 8; k++) {
                size_t n = (size_t)((lens[k] + s * 23) * scale * rs) + 1;
                if (comb_[s][k].d.size() != n) { comb_[s][k].d.assign(n, 0.0f); comb_[s][k].i = 0; }
            }
            for (int k = 0; k < 4; k++) {
                size_t n = (size_t)((aps[k] + s * 23) * scale) + 1;
                if (ap_[s][k].d.size() != n) { ap_[s][k].d.assign(n, 0.0f); ap_[s][k].i = 0; }
            }
        }
        float decay = p_.DecayTime < 0.1f ? 0.1f : p_.DecayTime;
        for (int k = 0; k < 8; k++) fb_[k] = powf(10.0f, -3.0f * (float)comb_[0][k].d.size() / ((rate_ ? rate_ : 44100) * decay));
        float hf = p_.RoomFilterHF < -100 ? -100 : p_.RoomFilterHF > 0 ? 0 : p_.RoomFilterHF;   /* dB at the room filter frequency */
        damp_ = 1.0f - powf(10.0f, hf / 20.0f);
        if (damp_ > 0.95f) damp_ = 0.95f;
        float mix = p_.WetDryMix < 0 ? 0 : p_.WetDryMix > 100 ? 1.0f : p_.WetDryMix / 100.0f;
        float level = powf(10.0f, (p_.RoomFilterMain + p_.ReverbGain) / 20.0f);
        wet_ = mix * level * 0.06f;   /* the comb bank's gain is about 16 */
        dry_ = 1.0f - mix;
    }
public:
    Reverb(const GUID &clsid, bool v27) : XapoBase(clsid, "AudioReverb", XAPO_FLAG_FRAMERATE_MUST_MATCH), v27_(v27)
    {
        memset(&p_, 0, sizeof p_);   /* XAUDIO2FX_REVERB_DEFAULT_* */
        p_.WetDryMix = 100.0f; p_.ReflectionsDelay = 5; p_.ReverbDelay = 5; p_.RearDelay = 5; p_.SideDelay = 5; p_.PositionLeft = 6;
        p_.PositionRight = 6; p_.PositionMatrixLeft = 27; p_.PositionMatrixRight = 27; p_.EarlyDiffusion = 8; p_.LateDiffusion = 8;
        p_.LowEQGain = 8; p_.LowEQCutoff = 4; p_.HighEQGain = 8; p_.HighEQCutoff = 4; p_.RoomFilterFreq = 5000.0f; p_.RoomFilterMain = 0.0f;
        p_.RoomFilterHF = 0.0f; p_.ReflectionsGain = 0.0f; p_.ReverbGain = 0.0f; p_.DecayTime = 1.0f; p_.Density = 100.0f; p_.RoomSize = 100.0f;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IXAPOParameters || iid == IID_IXAPO27Parameters)) { *out = static_cast<IXAPOParameters *>(new XapoParams<Reverb>(this)); return S_OK; }
        return qi(iid, out, { &IID_IXAPO, &IID_IXAPO27 });
    }
    void locked()
    {
        tt::ScopedLock l(lock_);
        for (auto &s : comb_) for (auto &c : s) { c.d.clear(); c.store = 0; }
        for (auto &s : ap_) for (auto &c : s) c.d.clear();
        tune();
    }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out) return;
        UINT32 n = in->ValidFrameCount;
        const float *s = (const float *)in->pBuffer;
        float *o = (float *)out->pBuffer;
        out->ValidFrameCount = n;
        out->BufferFlags = 1;
        tt::ScopedLock l(lock_);
        for (UINT32 i = 0; i < n; i++) {
            float x[2] = { s[i * in_ch_], s[i * in_ch_ + (in_ch_ > 1)] }, wet[2];
            float mono = (x[0] + x[1]) * 0.5f;
            for (int side = 0; side < 2; side++) {
                float acc = 0;
                for (int k = 0; k < 8; k++) {
                    Line &c = comb_[side][k];
                    float y = c.d[c.i];
                    c.store = y * (1 - damp_) + c.store * damp_;
                    c.d[c.i] = mono + c.store * fb_[k];
                    if (++c.i == c.d.size()) c.i = 0;
                    acc += y;
                }
                for (int k = 0; k < 4; k++) {
                    Line &a = ap_[side][k];
                    float b = a.d[a.i];
                    a.d[a.i] = acc + b * 0.5f;
                    acc = b - acc;
                    if (++a.i == a.d.size()) a.i = 0;
                }
                wet[side] = acc;
            }
            for (UINT32 c = 0; c < out_ch_; c++) {
                float dry = c < in_ch_ ? s[i * in_ch_ + c] : 0.0f;
                o[i * out_ch_ + c] = enabled ? dry * dry_ + wet[c & 1] * wet_ : dry;
            }
        }
    }
    void set_params(const void *p, UINT32 n)
    {
        tt::ScopedLock l(lock_);
        if (v27_ ? n < sizeof(XAUDIO2FX_REVERB_PARAMETERS27) : n < sizeof(XAUDIO2FX_REVERB_PARAMETERS) - sizeof(BOOL)) return;
        if (v27_) {   /* 2.7 has no SideDelay and no DisableLateField */
            const auto *q = (const XAUDIO2FX_REVERB_PARAMETERS27 *)p;
            BYTE *dst = (BYTE *)&p_;
            memcpy(dst, q, 10);
            memcpy(dst + 11, (const BYTE *)q + 10, sizeof *q - 10);
            p_.SideDelay = q->RearDelay;
        } else memcpy(&p_, p, n < sizeof p_ ? n : sizeof p_);
        tune();
    }
    void get_params(void *p, UINT32 n)
    {
        tt::ScopedLock l(lock_);
        if (v27_) {
            if (n < sizeof(XAUDIO2FX_REVERB_PARAMETERS27)) return;
            BYTE *dst = (BYTE *)p;
            memcpy(dst, &p_, 10);
            memcpy(dst + 10, (const BYTE *)&p_ + 11, sizeof(XAUDIO2FX_REVERB_PARAMETERS27) - 10);
        } else memcpy(p, &p_, n < sizeof p_ ? n : sizeof p_);
    }
};

/* ------------------------------------------------------------------ xapofx: FXEQ, FXMasteringLimiter, FXReverb, FXEcho */
/* CreateFX's effects (xapofx1_x and xaudio2_8/2_9): in-place XAPOs on float, the parameters of
 * xapofx.h. Out-of-range parameters are clamped to the documented ranges (the SDK only asserts). */
struct FXEQ_PARAMETERS { float FrequencyCenter0, Gain0, Bandwidth0, FrequencyCenter1, Gain1, Bandwidth1, FrequencyCenter2, Gain2, Bandwidth2,
                         FrequencyCenter3, Gain3, Bandwidth3; };
struct FXMASTERINGLIMITER_PARAMETERS { UINT32 Release, Loudness; };
struct FXREVERB_PARAMETERS { float Diffusion, RoomSize; };
struct FXECHO_PARAMETERS { float WetDryMix, Feedback, Delay; };
struct FXECHO_INITDATA { float MaxDelay; };
TT_GUID(CLSID_FXEQ27, 0xA90BC001, 0xE897, 0xE897, 0x74, 0x39, 0x43, 0x55, 0x00, 0x00, 0x00, 0x00);
TT_GUID(CLSID_FXMasteringLimiter27, 0xA90BC001, 0xE897, 0xE897, 0x74, 0x39, 0x43, 0x55, 0x00, 0x00, 0x00, 0x01);
TT_GUID(CLSID_FXReverb27, 0xA90BC001, 0xE897, 0xE897, 0x74, 0x39, 0x43, 0x55, 0x00, 0x00, 0x00, 0x02);
TT_GUID(CLSID_FXEcho27, 0xA90BC001, 0xE897, 0xE897, 0x74, 0x39, 0x43, 0x55, 0x00, 0x00, 0x00, 0x03);
TT_GUID(CLSID_FXEQ, 0xF5E01117, 0xD6C4, 0x485A, 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA);
TT_GUID(CLSID_FXMasteringLimiter, 0xC4137916, 0x2BE1, 0x46FD, 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56);
TT_GUID(CLSID_FXReverb, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);
TT_GUID(CLSID_FXEcho, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);

inline float clampf(float v, float lo, float hi) { return !(v >= lo) ? lo : v > hi ? hi : v; }

/* parameters behind a lock, the IXAPOParameters tear-off and in-place processing for the four effects */
template <class D, class P> class FxXapo : public XapoBase<D> {
protected:
    P p_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
public:
    FxXapo(const GUID &clsid, const char *name, const P &def)
        : XapoBase<D>(clsid, name, XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED), p_(def) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && (iid == IID_IXAPOParameters || iid == IID_IXAPO27Parameters)) { *out = static_cast<IXAPOParameters *>(new XapoParams<D>(static_cast<D *>(this))); return S_OK; }
        return this->qi(iid, out, { &IID_IXAPO, &IID_IXAPO27 });
    }
    void set_params(const void *p, UINT32 n)
    {
        if (!p || n != sizeof(P)) return;
        tt::ScopedLock l(lock_);
        memcpy(&p_, p, sizeof p_);
        static_cast<D *>(this)->clamp();
        if (this->locked_) static_cast<D *>(this)->tune();
    }
    void get_params(void *p, UINT32 n)
    {
        if (!p || n != sizeof(P)) return;
        tt::ScopedLock l(lock_);
        memcpy(p, &p_, sizeof p_);
    }
    void locked() { tt::ScopedLock l(lock_); static_cast<D *>(this)->reset_state(); static_cast<D *>(this)->tune(); }
    void WINAPI Process(UINT32, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL enabled) override
    {
        if (!in || !out) return;
        UINT32 n = in->ValidFrameCount, ch = this->in_ch_;
        if (out->pBuffer != in->pBuffer) memcpy(out->pBuffer, in->pBuffer, (size_t)n * ch * sizeof(float));
        out->ValidFrameCount = n;
        out->BufferFlags = in->BufferFlags;
        if (!enabled) return;
        tt::ScopedLock l(lock_);
        static_cast<D *>(this)->run((float *)out->pBuffer, n, ch, in->BufferFlags == 1 /* XAPO_BUFFER_VALID */);
    }
};

class FXEq final : public FxXapo<FXEq, FXEQ_PARAMETERS> {
    struct Band { float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0; std::vector<float> z1, z2; } band_[4];
public:
    explicit FXEq(const GUID &c) : FxXapo(c, "FXEQ", { 100, 1, 1, 800, 1, 1, 2000, 1, 1, 10000, 1, 1 }) {}
    void clamp()
    {
        float *f = &p_.FrequencyCenter0;
        for (int b = 0; b < 4; b++) { f[3 * b] = clampf(f[3 * b], 20, 20000); f[3 * b + 1] = clampf(f[3 * b + 1], 0.126f, 7.94f); f[3 * b + 2] = clampf(f[3 * b + 2], 0.1f, 2.0f); }
    }
    void reset_state() { for (Band &b : band_) { b.z1.assign(in_ch_, 0.0f); b.z2.assign(in_ch_, 0.0f); } }
    void tune()   /* peaking filters: gain (linear), bandwidth in octaves */
    {
        const float *f = &p_.FrequencyCenter0;
        float rate = rate_ ? (float)rate_ : 48000.0f;
        for (int k = 0; k < 4; k++) {
            float fc = clampf(f[3 * k], 20, rate * 0.45f), A = sqrtf(f[3 * k + 1]), w = 2 * 3.14159265f * fc / rate, s = sinf(w);
            float alpha = s * sinhf(logf(2.0f) / 2 * f[3 * k + 2] * w / s), a0 = 1 + alpha / A;
            Band &b = band_[k];
            b.b0 = (1 + alpha * A) / a0; b.b1 = -2 * cosf(w) / a0; b.b2 = (1 - alpha * A) / a0; b.a1 = b.b1; b.a2 = (1 - alpha / A) / a0;
        }
    }
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        for (Band &b : band_) {
            if (b.b0 == 1 && b.b1 == b.a1 && b.b2 == b.a2) continue;   /* unity gain */
            for (UINT32 c = 0; c < ch && c < b.z1.size(); c++)
                for (UINT32 i = 0; i < n; i++) {
                    float v = x[i * ch + c], y = b.b0 * v + b.z1[c];
                    b.z1[c] = b.b1 * v - b.a1 * y + b.z2[c];
                    b.z2[c] = b.b2 * v - b.a2 * y;
                    x[i * ch + c] = y;
                }
        }
    }
};

class FXEcho final : public FxXapo<FXEcho, FXECHO_PARAMETERS> {
    std::vector<float> line_;
    size_t pos_ = 0, len_ = 1;
    float max_delay_ = 2000;   /* ms, FXECHO_INITDATA */
public:
    explicit FXEcho(const GUID &c) : FxXapo(c, "FXEcho", { 0.5f, 0.5f, 500 }) {}
    HRESULT WINAPI Initialize(const void *data, UINT32 size) override
    {
        if (!data) return S_OK;
        if (size != sizeof(FXECHO_INITDATA)) return E_INVALIDARG;
        float m = ((const FXECHO_INITDATA *)data)->MaxDelay;
        if (!(m >= 1 && m <= 2000)) return E_INVALIDARG;
        max_delay_ = m;
        clamp();
        return S_OK;
    }
    void clamp() { p_.WetDryMix = clampf(p_.WetDryMix, 0, 1); p_.Feedback = clampf(p_.Feedback, 0, 1); p_.Delay = clampf(p_.Delay, 1, max_delay_); }
    void reset_state() { len_ = (size_t)((rate_ ? rate_ : 48000) * max_delay_ / 1000) + 2; line_.assign(len_ * in_ch_, 0.0f); pos_ = 0; }
    void tune() {}
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        if (line_.size() < len_ * ch) return;
        size_t d = (size_t)(p_.Delay * (rate_ ? rate_ : 48000) / 1000 + 0.5f);
        if (d < 1) d = 1;
        if (d >= len_) d = len_ - 1;
        float wet = p_.WetDryMix, fb = p_.Feedback;
        for (UINT32 i = 0; i < n; i++) {
            size_t rd = (pos_ + len_ - d) % len_;
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], e = line_[rd * ch + c];
                line_[pos_ * ch + c] = v + fb * e;
                x[i * ch + c] = v * (1 - wet) + e * wet;
            }
            if (++pos_ == len_) pos_ = 0;
        }
    }
};

/* a peak limiter: the loudness gain, then an instant attack keeps every sample below -0.1 dBFS; the
 * gain recovers with the release time (Release in units of 10 ms) */
class FXLimiter final : public FxXapo<FXLimiter, FXMASTERINGLIMITER_PARAMETERS> {
    float gr_ = 1, rel_ = 0.999f, gain_ = 1;
public:
    explicit FXLimiter(const GUID &c) : FxXapo(c, "FXMasteringLimiter", { 6, 1000 }) {}
    void clamp()
    {
        p_.Release = p_.Release < 1 ? 1 : p_.Release > 20 ? 20 : p_.Release;
        p_.Loudness = p_.Loudness < 1 ? 1 : p_.Loudness > 1800 ? 1800 : p_.Loudness;
    }
    void reset_state() { gr_ = 1; }
    void tune()
    {
        gain_ = p_.Loudness / 1000.0f;
        rel_ = expf(-1.0f / (p_.Release * 0.01f * (rate_ ? rate_ : 48000)));
    }
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        const float ceiling = 0.98855f;   /* -0.1 dBFS */
        for (UINT32 i = 0; i < n; i++) {
            float peak = 0;
            for (UINT32 c = 0; c < ch; c++) { float a = fabsf(x[i * ch + c] * gain_); if (a > peak) peak = a; }
            float want = peak > ceiling ? ceiling / peak : 1.0f;
            gr_ = want < gr_ ? want : want - (want - gr_) * rel_;
            for (UINT32 c = 0; c < ch; c++) x[i * ch + c] *= gain_ * gr_;
        }
    }
};

/* a small reverberator: 4 damped combs into 2 all-passes per channel; the room size sets the decay,
 * the diffusion the all-pass gain; the reverb adds to the dry signal */
class FXReverbFx final : public FxXapo<FXReverbFx, FXREVERB_PARAMETERS> {
    struct Line { std::vector<float> d; size_t i = 0; float lp = 0; };
    std::vector<Line> comb_, ap_;   /* 4 / 2 per channel */
    float fb_[4] = {}, apg_ = 0.5f;
public:
    explicit FXReverbFx(const GUID &c) : FxXapo(c, "FXReverb", { 0.9f, 0.6f }) {}
    void clamp() { p_.Diffusion = clampf(p_.Diffusion, 0, 1); p_.RoomSize = clampf(p_.RoomSize, 0.0001f, 1); }
    void reset_state()
    {
        static const unsigned cl[4] = { 1557, 1617, 1491, 1422 }, al[2] = { 225, 556 };
        float sc = (rate_ ? rate_ : 48000) / 44100.0f;
        comb_.assign(4 * in_ch_, Line());
        ap_.assign(2 * in_ch_, Line());
        for (UINT32 c = 0; c < in_ch_; c++) {
            for (int k = 0; k < 4; k++) comb_[c * 4 + k].d.assign((size_t)((cl[k] + 23 * (c & 1)) * sc) + 1, 0.0f);
            for (int k = 0; k < 2; k++) ap_[c * 2 + k].d.assign((size_t)((al[k] + 23 * (c & 1)) * sc) + 1, 0.0f);
        }
    }
    void tune()
    {
        float rt = 0.1f + 3.9f * p_.RoomSize, rate = (float)(rate_ ? rate_ : 48000);
        for (int k = 0; k < 4 && k < (int)comb_.size(); k++) fb_[k] = powf(10.0f, -3.0f * comb_[k].d.size() / (rt * rate));
        apg_ = 0.2f + 0.5f * p_.Diffusion;
    }
    void run(float *x, UINT32 n, UINT32 ch, bool)
    {
        if (comb_.size() < 4 * ch) return;
        for (UINT32 i = 0; i < n; i++)
            for (UINT32 c = 0; c < ch; c++) {
                float v = x[i * ch + c], acc = 0;
                for (int k = 0; k < 4; k++) {
                    Line &l = comb_[c * 4 + k];
                    float y = l.d[l.i];
                    l.lp = y * 0.8f + l.lp * 0.2f;
                    l.d[l.i] = v + l.lp * fb_[k];
                    if (++l.i == l.d.size()) l.i = 0;
                    acc += y;
                }
                acc *= 0.25f;
                for (int k = 0; k < 2; k++) {
                    Line &a = ap_[c * 2 + k];
                    float b = a.d[a.i];
                    a.d[a.i] = acc + apg_ * b;
                    acc = b - apg_ * (acc + apg_ * b);
                    if (++a.i == a.d.size()) a.i = 0;
                }
                x[i * ch + c] = v + acc;
            }
    }
};

TT_GUID(CLSID_AudioVolumeMeter_29, 0x4FC3B166, 0x972A, 0x40CF, 0xBC, 0x37, 0x7D, 0xB0, 0x3D, 0xB2, 0xFB, 0xA3);
TT_GUID(CLSID_AudioReverb_29, 0xC2633B16, 0x471B, 0x4498, 0xB8, 0xC5, 0x4F, 0x09, 0x59, 0xE2, 0xEC, 0x09);

/* ------------------------------------------------------------------ 2.7 COM classes */
/* A native redistributable DLL wins: if xaudio2_7.dll (or the version's DLL) loads natively, its
 * class factory makes the object; otherwise the builtin does. */
HRESULT native_first(const char *dll, const GUID &clsid, const GUID &iid, void **out)
{
    DWORD err = 0;
    tt_module *m = tt_load_library(dll, &err);
    if (!m) return REGDB_E_CLASSNOTREG;
    if (m->builtin) return S_FALSE;
    typedef HRESULT (WINAPI *dgco_t)(const GUID &, const GUID &, void **);
    dgco_t dgco = (dgco_t)tt_get_proc_address(m, "DllGetClassObject", 0);
    IClassFactory_ *cf = nullptr;
    if (!dgco || dgco(clsid, IID_IClassFactory, (void **)&cf) != S_OK || !cf) return S_FALSE;
    HRESULT hr = cf->CreateInstance(nullptr, iid, out);
    cf->Release();
    return hr;
}
template <class T> HRESULT make(T *o, const GUID &iid, void **out) { HRESULT hr = o->QueryInterface(iid, out); o->Release(); return hr; }
HRESULT create_xa27(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_7.dll", CLSID_XAudio2_27, iid, out);
    if (hr != S_FALSE && hr != REGDB_E_CLASSNOTREG) return hr;
    return make(new XAudio27(), iid, out);
}
HRESULT create_xa27d(const GUID &iid, void **out) { return make(new XAudio27(), iid, out); }
HRESULT create_xa26(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_6.dll", CLSID_XAudio2_26, iid, out);
    return hr != S_FALSE && hr != REGDB_E_CLASSNOTREG ? hr : make(new XAudio27(), iid, out);
}
HRESULT create_xa25(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_5.dll", CLSID_XAudio2_25, iid, out);
    return hr != S_FALSE && hr != REGDB_E_CLASSNOTREG ? hr : make(new XAudio27(), iid, out);
}
HRESULT create_xa24(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_4.dll", CLSID_XAudio2_24, iid, out);
    return hr != S_FALSE && hr != REGDB_E_CLASSNOTREG ? hr : make(new XAudio27(), iid, out);
}
/* the AudioVolumeMeter and AudioReverb of XAudio 2.0-2.6 (2.7's above): the same objects as 2.7's */
TT_GUID(CLSID_AudioVolumeMeter_20, 0xC0C56F46, 0x29B1, 0x44E9, 0x99, 0x39, 0xA3, 0x2C, 0xE8, 0x68, 0x67, 0xE2);
TT_GUID(CLSID_AudioVolumeMeter_21, 0xC1E3F122, 0xA2EA, 0x442C, 0x85, 0x4F, 0x20, 0xD9, 0x8F, 0x83, 0x57, 0xA1);
TT_GUID(CLSID_AudioVolumeMeter_22, 0xF5CA7B34, 0x8055, 0x42C0, 0xB8, 0x36, 0x21, 0x61, 0x29, 0xEB, 0x7E, 0x30);
TT_GUID(CLSID_AudioVolumeMeter_23, 0xE180344B, 0xAC83, 0x4483, 0x95, 0x9E, 0x18, 0xA5, 0xC5, 0x6A, 0x5E, 0x19);
TT_GUID(CLSID_AudioVolumeMeter_24, 0xC7338B95, 0x52B8, 0x4542, 0xAA, 0x79, 0x42, 0xEB, 0x01, 0x6C, 0x8C, 0x1C);
TT_GUID(CLSID_AudioVolumeMeter_25, 0x2139E6DA, 0xC341, 0x4774, 0x9A, 0xC3, 0xB4, 0xE0, 0x26, 0x34, 0x7F, 0x64);
TT_GUID(CLSID_AudioVolumeMeter_26, 0xE48C5A3F, 0x93EF, 0x43BB, 0xA0, 0x92, 0x2C, 0x7C, 0xEB, 0x94, 0x6F, 0x27);
TT_GUID(CLSID_AudioReverb_20, 0x6F6EA3A9, 0x2CF5, 0x41CF, 0x91, 0xC1, 0x21, 0x70, 0xB1, 0x54, 0x00, 0x63);
TT_GUID(CLSID_AudioReverb_21, 0xF4769300, 0xB949, 0x4DF9, 0xB3, 0x33, 0x00, 0xD3, 0x39, 0x32, 0xE9, 0xA6);
TT_GUID(CLSID_AudioReverb_22, 0x629CF0DE, 0x3ECC, 0x41E7, 0x99, 0x26, 0xF7, 0xE4, 0x3E, 0xEB, 0xEC, 0x51);
TT_GUID(CLSID_AudioReverb_23, 0x9CAB402C, 0x1D37, 0x44B4, 0x88, 0x6D, 0xFA, 0x4F, 0x36, 0x17, 0x0A, 0x4C);
TT_GUID(CLSID_AudioReverb_24, 0x8BB7778B, 0x645B, 0x4475, 0x9A, 0x73, 0x1D, 0xE3, 0x17, 0x0B, 0xD3, 0xAF);
TT_GUID(CLSID_AudioReverb_25, 0xD06DF0D0, 0x8518, 0x441E, 0x82, 0x2F, 0x54, 0x51, 0xD5, 0xC5, 0x95, 0xB8);
TT_GUID(CLSID_AudioReverb_26, 0xCECEC95A, 0xD894, 0x491A, 0xBE, 0xE3, 0x5E, 0x10, 0x6F, 0xB5, 0x9F, 0x2D);
template <const GUID &C> HRESULT create_meter_old(const GUID &iid, void **out) { return make(new VolumeMeter(C), iid, out); }
template <const GUID &C> HRESULT create_reverb_old(const GUID &iid, void **out) { return make(new Reverb(C, true), iid, out); }

HRESULT create_meter27(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_7.dll", CLSID_AudioVolumeMeter_27, iid, out);
    return hr != S_FALSE && hr != REGDB_E_CLASSNOTREG ? hr : make(new VolumeMeter(CLSID_AudioVolumeMeter_27), iid, out);
}
HRESULT create_reverb27(const GUID &iid, void **out)
{
    HRESULT hr = native_first("xaudio2_7.dll", CLSID_AudioReverb_27, iid, out);
    return hr != S_FALSE && hr != REGDB_E_CLASSNOTREG ? hr : make(new Reverb(CLSID_AudioReverb_27, true), iid, out);
}

} // namespace

TT_COM_CLASS(XAudio2_27, CLSID_XAudio2_27, create_xa27)
TT_COM_CLASS(XAudio2_27d, CLSID_XAudio2_27d, create_xa27d)
TT_COM_CLASS(XAudio2_26, CLSID_XAudio2_26, create_xa26)
TT_COM_CLASS(XAudio2_25, CLSID_XAudio2_25, create_xa25)
TT_COM_CLASS(XAudio2_24, CLSID_XAudio2_24, create_xa24)
TT_COM_CLASS(AudioVolumeMeter_27, CLSID_AudioVolumeMeter_27, create_meter27)
TT_COM_CLASS(AudioReverb_27, CLSID_AudioReverb_27, create_reverb27)
#define XA2_OLD_FX(n) TT_COM_CLASS(AudioVolumeMeter_##n, CLSID_AudioVolumeMeter_##n, create_meter_old<CLSID_AudioVolumeMeter_##n>) \
    TT_COM_CLASS(AudioReverb_##n, CLSID_AudioReverb_##n, create_reverb_old<CLSID_AudioReverb_##n>)
XA2_OLD_FX(20) XA2_OLD_FX(21) XA2_OLD_FX(22) XA2_OLD_FX(23) XA2_OLD_FX(24) XA2_OLD_FX(25) XA2_OLD_FX(26)

/* ------------------------------------------------------------------ X3DAudio */

namespace {
struct X3DVEC { float x, y, z; };
struct X3DAUDIO_CONE { float InnerAngle, OuterAngle, InnerVolume, OuterVolume, InnerLPF, OuterLPF, InnerReverb, OuterReverb; };
struct X3DAUDIO_DISTANCE_CURVE_POINT { float Distance, DSPSetting; };
struct X3DAUDIO_DISTANCE_CURVE { X3DAUDIO_DISTANCE_CURVE_POINT *pPoints; UINT32 PointCount; };
struct X3DAUDIO_LISTENER { X3DVEC OrientFront, OrientTop, Position, Velocity; X3DAUDIO_CONE *pCone; };
struct X3DAUDIO_EMITTER {
    X3DAUDIO_CONE *pCone; X3DVEC OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle; UINT32 ChannelCount; float ChannelRadius; float *pChannelAzimuths;
    X3DAUDIO_DISTANCE_CURVE *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
};
struct X3DAUDIO_DSP_SETTINGS {
    float *pMatrixCoefficients, *pDelayTimes; UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor, EmitterToListenerAngle, EmitterToListenerDistance,
        EmitterVelocityComponent, ListenerVelocityComponent;
};
/* the 20-byte X3DAUDIO_HANDLE */
struct X3DHandle { UINT32 mask; float speed_of_sound; UINT32 channels; float reserved[2]; };
static_assert(sizeof(X3DHandle) == 20);
enum : UINT32 { X3D_MATRIX = 1, X3D_DELAY = 2, X3D_LPF_DIRECT = 4, X3D_LPF_REVERB = 8, X3D_REVERB = 0x10, X3D_DOPPLER = 0x20,
                X3D_EMITTER_ANGLE = 0x40, X3D_ZEROCENTER = 0x10000, X3D_REDIRECT_TO_LFE = 0x20000 };
constexpr float X3D_PI = 3.14159265358979f;

X3DVEC sub(X3DVEC a, X3DVEC b) { return { a.x - b.x, a.y - b.y, a.z - b.z }; }
float dot(X3DVEC a, X3DVEC b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
X3DVEC cross(X3DVEC a, X3DVEC b) { return { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x }; }
float len(X3DVEC a) { return sqrtf(dot(a, a)); }
X3DVEC scale(X3DVEC a, float s) { return { a.x * s, a.y * s, a.z * s }; }
X3DVEC norm(X3DVEC a) { float l = len(a); return l > 1e-7f ? scale(a, 1.0f / l) : X3DVEC{ 0, 0, 0 }; }

/* piecewise linear in distance / scaler; the default volume curve is the inverse law */
float curve(const X3DAUDIO_DISTANCE_CURVE *c, float nd, const X3DAUDIO_DISTANCE_CURVE_POINT *def, UINT32 ndef)
{
    const X3DAUDIO_DISTANCE_CURVE_POINT *p = c && c->pPoints && c->PointCount ? c->pPoints : def;
    UINT32 n = c && c->pPoints && c->PointCount ? c->PointCount : ndef;
    if (nd <= p[0].Distance) return p[0].DSPSetting;
    for (UINT32 i = 1; i < n; i++)
        if (nd <= p[i].Distance) {
            float t = (nd - p[i - 1].Distance) / (p[i].Distance - p[i - 1].Distance);
            return p[i - 1].DSPSetting + t * (p[i].DSPSetting - p[i - 1].DSPSetting);
        }
    return p[n - 1].DSPSetting;
}
/* inner/outer cone interpolation by the angle off the cone's front */
float cone_value(const X3DAUDIO_CONE *c, float angle, float inner, float outer)
{
    float ia = c->InnerAngle * 0.5f, oa = c->OuterAngle * 0.5f;
    if (angle <= ia) return inner;
    if (angle >= oa || oa <= ia) return outer;
    return inner + (outer - inner) * (angle - ia) / (oa - ia);
}
/* speaker azimuths (radians, clockwise from the front) of a channel mask, in channel order */
UINT32 speakers(UINT32 mask, float *az, bool *lfe)
{
    static const float pos[18] = { -X3D_PI / 4, X3D_PI / 4, 0, 0, -3 * X3D_PI / 4, 3 * X3D_PI / 4, -X3D_PI / 8, X3D_PI / 8, X3D_PI,
                                   -X3D_PI / 2, X3D_PI / 2, 0, -X3D_PI / 4, 0, X3D_PI / 4, -3 * X3D_PI / 4, X3D_PI, 3 * X3D_PI / 4 };
    UINT32 n = 0;
    for (int b = 0; b < 18; b++) if (mask & (1u << b)) { az[n] = pos[b]; lfe[n] = b == 3; n++; }
    return n;
}
float wrap(float a) { while (a > X3D_PI) a -= 2 * X3D_PI; while (a < -X3D_PI) a += 2 * X3D_PI; return a; }
/* constant-power pan between the two speakers around azimuth a */
void pan(float a, const float *az, const bool *skip, UINT32 n, float gain, float *out)
{
    int best_l = -1, best_r = -1;
    float dl = 10, dr = 10;
    for (UINT32 i = 0; i < n; i++) {
        if (skip[i]) continue;
        float d = wrap(az[i] - a);   /* > 0: speaker clockwise of the source */
        if (d >= 0 && d < dr) { dr = d; best_r = (int)i; }
        if (d <= 0 && -d < dl) { dl = -d; best_l = (int)i; }
    }
    if (best_l < 0 && best_r < 0) return;
    if (best_l < 0 || best_r < 0 || best_l == best_r) { out[best_l >= 0 ? best_l : best_r] += gain; return; }
    float span = dl + dr, t = span > 0 ? dl / span : 0.5f;
    out[best_l] += gain * cosf(t * X3D_PI / 2);
    out[best_r] += gain * sinf(t * X3D_PI / 2);
}
} // namespace

static HRESULT x3d_init(UINT32 mask, float speed, BYTE *handle)
{
    if (!handle || !(speed >= 0.000001f)) return E_INVALIDARG;   /* FLT_MIN and up */
    UINT32 n = __builtin_popcount(mask & 0x3FFFF);
    if (!n) return E_INVALIDARG;
    X3DHandle h = { mask, speed, n, { 0, 0 } };
    memcpy(handle, &h, sizeof h);
    return S_OK;
}
static CDECL HRESULT tt_X3DAudioInitialize(UINT32 mask, float speed, BYTE *handle) { return x3d_init(mask, speed, handle); }

static CDECL void tt_X3DAudioCalculate(const BYTE *handle, const X3DAUDIO_LISTENER *l, const X3DAUDIO_EMITTER *e, UINT32 flags, X3DAUDIO_DSP_SETTINGS *dsp)
{
    if (!handle || !l || !e || !dsp) return;
    X3DHandle h;
    memcpy(&h, handle, sizeof h);
    X3DVEC front = norm(l->OrientFront), top = norm(l->OrientTop), right = cross(top, front);   /* left-handed */
    X3DVEC d = sub(e->Position, l->Position);
    float dist = len(d), scaler = e->CurveDistanceScaler > 0 ? e->CurveDistanceScaler : 1.0f, nd = dist / scaler;
    dsp->EmitterToListenerDistance = dist;
    static const X3DAUDIO_DISTANCE_CURVE_POINT lpf_direct[] = { { 0, 1.0f }, { 1, 0.75f } }, lpf_reverb[] = { { 0, 0.75f }, { 1, 0.75f } },
                                               reverb[] = { { 0, 1.0f }, { 1, 0.0f } };
    float att;
    if (e->pVolumeCurve) att = curve(e->pVolumeCurve, nd, nullptr, 0);
    else att = nd <= 1.0f ? 1.0f : 1.0f / nd;   /* inverse square law (intensity), as amplitude */
    /* listener and emitter cones */
    X3DVEC to_listener = norm(scale(d, -1.0f)), to_emitter = norm(d);
    float cone_vol = 1, cone_lpf = 1, cone_rev = 1;
    if (e->pCone && dist > 0) {
        float a = acosf(fmaxf(-1, fminf(1, dot(norm(e->OrientFront), to_listener))));
        cone_vol *= cone_value(e->pCone, a, e->pCone->InnerVolume, e->pCone->OuterVolume);
        cone_lpf *= cone_value(e->pCone, a, e->pCone->InnerLPF, e->pCone->OuterLPF);
        cone_rev *= cone_value(e->pCone, a, e->pCone->InnerReverb, e->pCone->OuterReverb);
    }
    if (l->pCone && dist > 0) {
        float a = acosf(fmaxf(-1, fminf(1, dot(front, to_emitter))));
        cone_vol *= cone_value(l->pCone, a, l->pCone->InnerVolume, l->pCone->OuterVolume);
        cone_lpf *= cone_value(l->pCone, a, l->pCone->InnerLPF, l->pCone->OuterLPF);
        cone_rev *= cone_value(l->pCone, a, l->pCone->InnerReverb, l->pCone->OuterReverb);
    }
    if (flags & X3D_MATRIX && dsp->pMatrixCoefficients) {
        float az[18]; bool lfe[18], skip[18];
        UINT32 n = speakers(h.mask, az, lfe), src = e->ChannelCount ? e->ChannelCount : 1;
        for (UINT32 i = 0; i < n; i++) skip[i] = lfe[i] || ((flags & X3D_ZEROCENTER) && az[i] == 0 && (h.mask & 4) && i == (UINT32)__builtin_popcount(h.mask & 3));
        float *m = dsp->pMatrixCoefficients;
        memset(m, 0, sizeof(float) * src * dsp->DstChannelCount);
        float lfe_gain = e->pLFECurve ? curve(e->pLFECurve, nd, nullptr, 0) : att;
        X3DVEC etop = norm(e->OrientTop), efront = norm(e->OrientFront), eright = cross(etop, efront);
        for (UINT32 s = 0; s < src; s++) {
            X3DVEC p = d;
            if (src > 1) {   /* multichannel emitters: channels on a circle around the emitter */
                float ca = e->pChannelAzimuths ? e->pChannelAzimuths[s] : 0;
                p = { d.x + (eright.x * sinf(ca) + efront.x * cosf(ca)) * e->ChannelRadius, d.y + (eright.y * sinf(ca) + efront.y * cosf(ca)) * e->ChannelRadius,
                      d.z + (eright.z * sinf(ca) + efront.z * cosf(ca)) * e->ChannelRadius };
                if (e->pChannelAzimuths && e->pChannelAzimuths[s] == 2 * X3D_PI) {   /* X3DAUDIO_2PI: an LFE channel */
                    for (UINT32 k = 0; k < n && k < dsp->DstChannelCount; k++) if (lfe[k]) m[k * src + s] = lfe_gain;
                    continue;
                }
            }
            float tmp[18] = {}, x = dot(p, right), z = dot(p, front), pl = len(p);
            float a = atan2f(x, z), gain = att * cone_vol;
            float inner = e->InnerRadius > 0 && pl < e->InnerRadius ? 1.0f - pl / e->InnerRadius : 0.0f;   /* inside: spread over all speakers */
            if (pl > 1e-6f) pan(a, az, skip, n, gain * (1.0f - inner), tmp);
            else inner = 1.0f;
            if (inner > 0) {
                UINT32 cnt = 0;
                for (UINT32 k = 0; k < n; k++) cnt += !skip[k];
                for (UINT32 k = 0; k < n; k++) if (!skip[k]) tmp[k] += gain * inner / sqrtf((float)(cnt ? cnt : 1));
            }
            for (UINT32 k = 0; k < n && k < dsp->DstChannelCount; k++) {
                if (lfe[k] && (flags & X3D_REDIRECT_TO_LFE)) tmp[k] = lfe_gain;
                m[k * src + s] = tmp[k];
            }
        }
    }
    if (flags & X3D_DELAY && dsp->pDelayTimes) {   /* interaural delay, stereo only */
        for (UINT32 i = 0; i < dsp->DstChannelCount; i++) dsp->pDelayTimes[i] = 0;
        if (h.mask == 3 && dist > 0) {
            float x = dot(d, right) / dist, itd = 1000.0f * 0.0875f * fabsf(x) / h.speed_of_sound;
            dsp->pDelayTimes[x > 0 ? 0 : 1] = itd;   /* the ear away from the source hears it later */
        }
    }
    if (flags & X3D_LPF_DIRECT) dsp->LPFDirectCoefficient = curve(e->pLPFDirectCurve, nd, lpf_direct, 2) * cone_lpf;
    if (flags & X3D_LPF_REVERB) dsp->LPFReverbCoefficient = curve(e->pLPFReverbCurve, nd, lpf_reverb, 2) * cone_lpf;
    if (flags & X3D_REVERB) dsp->ReverbLevel = curve(e->pReverbCurve, nd, reverb, 2) * cone_rev;
    if (flags & X3D_DOPPLER) {
        float c = h.speed_of_sound, ds = e->DopplerScaler > 0 ? e->DopplerScaler : 1.0f;
        float ve = 0, vl = 0;
        if (dist > 0) {
            X3DVEC u = to_listener;   /* from the emitter towards the listener */
            ve = dot(e->Velocity, u) * ds;
            vl = dot(l->Velocity, u) * ds;
            float lim = c * 0.5f;   /* keep the factor finite */
            ve = fmaxf(-lim, fminf(lim, ve));
            vl = fmaxf(-lim, fminf(lim, vl));
        }
        dsp->EmitterVelocityComponent = ve;
        dsp->ListenerVelocityComponent = vl;
        dsp->DopplerFactor = (c - vl) / (c - ve);
    }
    if (flags & X3D_EMITTER_ANGLE) dsp->EmitterToListenerAngle = dist > 0 ? acosf(fmaxf(-1, fminf(1, dot(norm(e->OrientFront), to_listener)))) : 0;
}

/* ------------------------------------------------------------------ exports */

static HRESULT xa2_create(IXAudio2 **out, UINT32 flags, bool v28)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (flags & ~XAUDIO2_DEBUG_ENGINE) return E_INVALIDARG;
    *out = new XAudio2(v28);
    return S_OK;
}
static WINAPI HRESULT tt_XAudio2Create(IXAudio2 **out, UINT32 flags, UINT32 processor) { (void)processor; return xa2_create(out, flags, false); }
static WINAPI HRESULT tt_XAudio2Create28(IXAudio2 **out, UINT32 flags, UINT32 processor) { (void)processor; return xa2_create(out, flags, true); }
static WINAPI HRESULT tt_XAudio2CreateWithVersionInfo(IXAudio2 **out, UINT32 flags, UINT32 processor, DWORD ntddi) { (void)processor; (void)ntddi; return xa2_create(out, flags, false); }
static WINAPI HRESULT tt_CreateAudioVolumeMeter(tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = new VolumeMeter(CLSID_AudioVolumeMeter_29);
    return S_OK;
}
static WINAPI HRESULT tt_CreateAudioReverb(tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = new Reverb(CLSID_AudioReverb_29, false);
    return S_OK;
}
/* the xapofx effects: xapofx1_0-1_5 know them by their 2.7 CLSIDs, xaudio2_8/2_9 by the newer ones;
 * both names work everywhere. Other CLSIDs (the AudioVolumeMeter/AudioReverb of every version) come
 * from their COM class, as Windows' CreateFX does. */
static HRESULT create_fx(const GUID *clsid, tt::IUnknown **out, const void *init, UINT32 size)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid) return E_POINTER;
    tt::IUnknown *x = nullptr;
    if (*clsid == CLSID_FXEQ || *clsid == CLSID_FXEQ27) x = new FXEq(*clsid);
    else if (*clsid == CLSID_FXEcho || *clsid == CLSID_FXEcho27) x = new FXEcho(*clsid);
    else if (*clsid == CLSID_FXMasteringLimiter || *clsid == CLSID_FXMasteringLimiter27) x = new FXLimiter(*clsid);
    else if (*clsid == CLSID_FXReverb || *clsid == CLSID_FXReverb27) x = new FXReverbFx(*clsid);
    else if (*clsid == CLSID_AudioVolumeMeter_29) x = new VolumeMeter(*clsid);
    else if (*clsid == CLSID_AudioReverb_29) x = new Reverb(*clsid, false);
    else {
        HRESULT hr = tt_com_create(*clsid, IID_IUnknown, (void **)&x);
        if (hr == REGDB_E_CLASSNOTREG) return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE: no such effect */
        if (hr != S_OK || !x) return hr == S_OK ? E_FAIL : hr;
    }
    if (init && size) {   /* through the effect's IXAPO (2.7's for the older classes) */
        IXAPO *xapo = nullptr;
        HRESULT hr = x->QueryInterface(IID_IXAPO, (void **)&xapo);
        if (hr != S_OK) hr = x->QueryInterface(IID_IXAPO27, (void **)&xapo);
        if (hr == S_OK) { hr = xapo->Initialize(init, size); xapo->Release(); }
        if (hr != S_OK) { x->Release(); return hr; }
    }
    *out = x;
    return S_OK;
}
static CDECL HRESULT tt_CreateFX(const GUID *clsid, tt::IUnknown **out, const void *init, UINT32 size) { return create_fx(clsid, out, init, size); }
/* xapofx1_0-1_5: CreateFX(clsid, effect) without init data (bug: the 2.8 signature read two
 * arguments the caller never passed, so FXEcho failed on stack garbage) */
static CDECL HRESULT tt_CreateFX_old(const GUID *clsid, tt::IUnknown **out) { return create_fx(clsid, out, nullptr, 0); }
static WINAPI HRESULT tt_xa2_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_xa2_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *gco_t)(const GUID *, DWORD, void *, const GUID *, void **);
    return ((gco_t)tt_builtin_lookup("ole32", "CoGetClassObject"))(clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, iid, out);
}
static WINAPI HRESULT tt_xa2_DllRegisterServer(void) { return S_OK; }

#define XA2_COM_EXPORTS { "DllCanUnloadNow", (void *)tt_xa2_DllCanUnloadNow }, { "DllGetClassObject", (void *)tt_xa2_DllGetClassObject }, \
    { "DllRegisterServer", (void *)tt_xa2_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_xa2_DllRegisterServer }
#define XA2_29_EXPORTS TT_X(XAudio2Create), TT_X(CreateAudioVolumeMeter), TT_X(CreateAudioReverb), TT_X(CreateFX), \
    TT_X(X3DAudioInitialize), TT_X(X3DAudioCalculate), TT_X(XAudio2CreateWithVersionInfo), \
    { "#1", (void *)tt_XAudio2Create }, { "#2", (void *)tt_CreateAudioReverb }, { "#3", (void *)tt_CreateAudioVolumeMeter }, \
    { "#4", (void *)tt_CreateFX }, { "#5", (void *)tt_X3DAudioCalculate }, { "#6", (void *)tt_X3DAudioInitialize }, \
    { "#7", (void *)tt_XAudio2CreateWithVersionInfo }
#define X3D_EXPORTS TT_X(X3DAudioInitialize), TT_X(X3DAudioCalculate), { "#1", (void *)tt_X3DAudioCalculate }, { "#2", (void *)tt_X3DAudioInitialize }

TT_EXPORTS("xaudio2_9", xaudio2_9, XA2_29_EXPORTS)
TT_EXPORTS("xaudio2_9redist", xaudio2_9redist, XA2_29_EXPORTS)
TT_EXPORTS("xaudio2_8", xaudio2_8, { "XAudio2Create", (void *)tt_XAudio2Create28 }, TT_X(CreateAudioVolumeMeter), TT_X(CreateAudioReverb),
    TT_X(CreateFX), TT_X(X3DAudioInitialize), TT_X(X3DAudioCalculate), { "#1", (void *)tt_XAudio2Create28 }, { "#2", (void *)tt_CreateAudioReverb },
    { "#3", (void *)tt_CreateAudioVolumeMeter }, { "#4", (void *)tt_CreateFX }, { "#5", (void *)tt_X3DAudioCalculate },
    { "#6", (void *)tt_X3DAudioInitialize })
TT_EXPORTS("xaudio2_7", xaudio2_7, XA2_COM_EXPORTS)
TT_EXPORTS("xaudio2_6", xaudio2_6, XA2_COM_EXPORTS)
TT_EXPORTS("xaudio2_5", xaudio2_5, XA2_COM_EXPORTS)
TT_EXPORTS("xaudio2_4", xaudio2_4, XA2_COM_EXPORTS)
TT_EXPORTS("x3daudio1_7", x3daudio1_7, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_6", x3daudio1_6, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_5", x3daudio1_5, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_4", x3daudio1_4, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_3", x3daudio1_3, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_2", x3daudio1_2, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_1", x3daudio1_1, X3D_EXPORTS)
TT_EXPORTS("x3daudio1_0", x3daudio1_0, X3D_EXPORTS)
TT_EXPORTS("xapofx1_5", xapofx1_5, { "CreateFX", (void *)tt_CreateFX_old }, { "#1", (void *)tt_CreateFX_old })
TT_EXPORTS("xapofx1_4", xapofx1_4, { "CreateFX", (void *)tt_CreateFX_old }, { "#1", (void *)tt_CreateFX_old })
TT_EXPORTS("xapofx1_3", xapofx1_3, { "CreateFX", (void *)tt_CreateFX_old }, { "#1", (void *)tt_CreateFX_old })
TT_EXPORTS("xapofx1_2", xapofx1_2, { "CreateFX", (void *)tt_CreateFX_old }, { "#1", (void *)tt_CreateFX_old })
TT_EXPORTS("xapofx1_1", xapofx1_1, { "CreateFX", (void *)tt_CreateFX_old }, { "#1", (void *)tt_CreateFX_old })
