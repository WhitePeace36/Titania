/* xaudio2_internal.h: declarations shared by the xaudio2*.cpp files (XAudio2, see xaudio2.cpp) */
#pragma once

#include "com_server.h"
#include "wasapi_com.h"
#include "mmcss.h"
#include "util/fiber_tls.h"
#include "util/io_threads.h"
#include "util/known_wait.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/retire_drain.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <deque>
#include <emmintrin.h>
#include <math.h>
#include <new>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#define TT_XA2_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

/* src/xaudio2_codec.cpp: xWMA/XMA2 packets -> interleaved float (nullptr/-1 without FFmpeg) */
struct tt_xa_codec;
tt_xa_codec *tt_xa_codec_open(WORD tag, unsigned ch, unsigned rate, unsigned block, unsigned avg_bytes, unsigned bits, DWORD mask,
                              const BYTE *extra, unsigned extra_len);
int tt_xa_codec_decode(tt_xa_codec *c, const BYTE *data, unsigned len, float **out_p, size_t *out_n, size_t *out_cap);
void tt_xa_codec_flush(tt_xa_codec *c);
void tt_xa_codec_close(tt_xa_codec *c);

/* Interfaces Titania calls on application objects (callbacks, XAPOs) need external linkage:
 * CLAUDE.md, "Known gotchas". Layouts follow the SDK's xaudio2.h/xapo.h (2.8/2.9). */
namespace tt_xa2 {
using tt_wasapi::WAVEFORMATEX;
using tt_wasapi::WAVEFORMATEXTENSIBLE;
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
    virtual void WINAPI GetState(XAUDIO2_VOICE_STATE *state, UINT32 flags) = 0;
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
/* WASAPI/MMDevAPI interfaces from canonical src/wasapi_com.h */
using IAudioClient_ = tt_wasapi::IAudioClient;
using IAudioRenderClient_ = tt_wasapi::IAudioRenderClient;
using IPropertyStore_ = tt_wasapi::IPropertyStore;
using IMMDevice_ = tt_wasapi::IMMDevice;
using IMMDeviceCollection_ = tt_wasapi::IMMDeviceCollection;
using IMMDeviceEnumerator_ = tt_wasapi::IMMDeviceEnumerator;
} // namespace tt_xa2
using namespace tt_xa2;

namespace tt_xa2 {


#define XAUDIO2_E_INVALID_CALL ((HRESULT)0x88960001)
#define XAUDIO2_E_DEVICE_INVALIDATED ((HRESULT)0x88960004)
inline constexpr HRESULT AUDCLNT_E_DEVICE_INVALIDATED_ = tt_wasapi::AUDCLNT_E_DEVICE_INVALIDATED;
#define XAPO_E_FORMAT_UNSUPPORTED ((HRESULT)0x88970001)
constexpr UINT32 XAUDIO2_COMMIT_NOW = 0, XAUDIO2_VOICE_NOPITCH = 0x2, XAUDIO2_VOICE_NOSRC = 0x4, XAUDIO2_VOICE_USEFILTER = 0x8,
    XAUDIO2_VOICE_MUSIC = 0x10, XAUDIO2_PLAY_TAILS = 0x20, XAUDIO2_END_OF_STREAM = 0x40, XAUDIO2_SEND_USEFILTER = 0x80,
    XAUDIO2_VOICE_NOSAMPLESPLAYED = 0x100, XAUDIO2_DEBUG_ENGINE = 0x1, XAUDIO2_MAX_QUEUED_BUFFERS = 64, XAUDIO2_MAX_LOOP_COUNT = 254,
    XAUDIO2_LOOP_INFINITE = 255, XAUDIO2_MAX_AUDIO_CHANNELS = 64, XAUDIO2_MIN_SAMPLE_RATE = 1000, XAUDIO2_MAX_SAMPLE_RATE = 200000;
constexpr float XAUDIO2_MAX_VOLUME_LEVEL = 16777216.0f, XAUDIO2_MIN_FREQ_RATIO = 1.0f / 1024, XAUDIO2_MAX_FREQ_RATIO = 1024.0f;
enum { LowPassFilter, BandPassFilter, HighPassFilter, NotchFilter, LowPassOnePoleFilter, HighPassOnePoleFilter };
enum { XAPO_FLAG_CHANNELS_MUST_MATCH = 1, XAPO_FLAG_FRAMERATE_MUST_MATCH = 2, XAPO_FLAG_BITSPERSAMPLE_MUST_MATCH = 4, XAPO_FLAG_INPLACE_SUPPORTED = 0x10, XAPO_FLAG_INPLACE_REQUIRED = 0x20 };

TT_GUID(IID_IXAudio2_29, 0x2B02E3CF, 0x2E0B, 0x4EC3, 0xBE, 0x45, 0x1B, 0x2A, 0x3F, 0xE7, 0x21, 0x0D);
TT_GUID(IID_IXAudio2_28, 0x60D8DAC8, 0x5AA1, 0x4E8E, 0xB5, 0x97, 0x2F, 0x5E, 0x28, 0x83, 0xD4, 0x84);
TT_GUID(IID_IXAudio2Extension, 0x84AC29BB, 0xD619, 0x44D2, 0xB1, 0x97, 0xE4, 0xAC, 0xF7, 0xDF, 0x3E, 0xD6);
TT_GUID(IID_IXAPO, 0xA410B984, 0x9839, 0x4819, 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB);
TT_GUID(IID_IXAPOParameters, 0x26D95C66, 0x80F2, 0x499A, 0xAD, 0x54, 0x5A, 0xE7, 0xF0, 0x1C, 0x6D, 0x98);
inline constexpr const GUID &CLSID_MMDeviceEnumerator_ = tt_wasapi::CLSID_MMDeviceEnumerator;
inline constexpr const GUID &IID_IMMDeviceEnumerator_ = tt_wasapi::IID_IMMDeviceEnumerator;
inline constexpr const GUID &IID_IAudioClient_ = tt_wasapi::IID_IAudioClient;
inline constexpr const GUID &IID_IAudioRenderClient_ = tt_wasapi::IID_IAudioRenderClient;
inline constexpr const GUID &KSDATAFORMAT_SUBTYPE_PCM_ = tt_wasapi::KSDATAFORMAT_SUBTYPE_PCM;
inline constexpr const GUID &KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_ = tt_wasapi::KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;

struct api_lit_ {
    const char *p;
    template <size_t N> consteval api_lit_(const char (&s)[N]) : p(s) {}
};
struct api_slot_ { void *fn; const char *dll; const char *name; uint8_t state; };
inline WINAPI __attribute__((noinline, cold)) void *api_slot_slow_(api_slot_ *s, const char *dll, const char *name)
{
    void *tmp = nullptr;
    void *f = tt_builtin_lookup_slot(&tmp, dll, name);
    if (f && __atomic_load_n(&s->state, __ATOMIC_RELAXED) == 0) {
        uint8_t exp = 0;
        if (__atomic_compare_exchange_n(&s->state, &exp, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            s->dll = dll; s->name = name; s->fn = f;
            __atomic_store_n(&s->state, 2, __ATOMIC_RELEASE);
        }
    }
    return f;
}
template <class F, class Tag = decltype([] {})>
__attribute__((always_inline)) static inline F api(api_lit_ dll, api_lit_ name)
{
    static api_slot_ slot_ = {};
    if (__builtin_expect(__atomic_load_n(&slot_.state, __ATOMIC_ACQUIRE) == 2 &&
                         slot_.dll == dll.p && slot_.name == name.p, 1))
        return (F)slot_.fn;
    return (F)api_slot_slow_(&slot_, dll.p, name.p);
}
inline BOOL k32_set_event(HANDLE h)
{
    static void *slot;
    return ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&slot, "kernel32", "SetEvent"))(h);
}
inline DWORD k32_wait_single(HANDLE h, DWORD ms)
{
    static void *slot;
    return ((DWORD (WINAPI *)(HANDLE, DWORD))tt_cached_builtin(&slot, "kernel32", "WaitForSingleObject"))(h, ms);
}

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
struct Svf { float low = 0, band = 0; };
/* Fallible float buffer for the real-time DSP thread (-fno-exceptions): retains capacity across passes
 * so pre-sized voices do zero heap allocations on DSP, and fails cleanly instead of aborting on OOM. */
struct FloatBuf {
    float *p = nullptr;
    size_t n = 0, cap = 0;
    FloatBuf() = default;
    FloatBuf(const FloatBuf &) = delete;
    FloatBuf &operator=(const FloatBuf &) = delete;
    ~FloatBuf() { free(p); }
    float *data() { return p; }
    const float *data() const { return p; }
    size_t size() const { return n; }
    float &operator[](size_t i) { return p[i]; }
    const float &operator[](size_t i) const { return p[i]; }
    bool reserve(size_t want)
    {
        if (want <= cap) return true;
        size_t nc = want;
        if (cap && cap <= SIZE_MAX / 2u && nc < cap + cap / 2u) nc = cap + cap / 2u;
        size_t bytes = 0;
        if (!tt::checked_mul(nc, sizeof(float), &bytes)) {
            nc = want;
            if (!tt::checked_mul(nc, sizeof(float), &bytes)) return false;
        }
        float *q = (float *)realloc(p, bytes);
        if (!q && nc > want) {
            nc = want;
            if (!tt::checked_mul(nc, sizeof(float), &bytes)) return false;
            q = (float *)realloc(p, bytes);
        }
        if (!q) return false;
        p = q; cap = nc;
        return true;
    }
    bool resize(size_t cnt) { if (!reserve(cnt)) return false; n = cnt; return true; }
    bool assign_zero(size_t cnt) { if (!resize(cnt)) return false; if (cnt) memset(p, 0, cnt * sizeof(float)); return true; }
    bool assign_copy(const float *src, size_t cnt) { if (!resize(cnt)) return false; if (cnt) memcpy(p, src, cnt * sizeof(float)); return true; }
    void shrink_len(size_t cnt) { if (cnt < n) n = cnt; }
};
struct Resampler {
    FloatBuf fifo;   /* frames x ch */
    UINT32 frames = 0, ch = 0, pad = 0;
    double pos = 1.0;
    bool reset(UINT32 c)
    {
        ch = c;
        if (!fifo.assign_zero(c)) { frames = 0; pos = 1.0; pad = 0; return false; }
        frames = 1; pos = 1.0; pad = 0;
        return true;
    }
    /* frames of the stream not played yet */
    UINT32 unplayed() const { UINT32 i = (UINT32)pos, end = frames > pad ? frames - pad : 0; return end > i ? end - i : 0; }
    bool pad_to(UINT32 need)
    {
        if (frames < need) {
            UINT32 n = need - frames;
            if (!push(nullptr, n)) return false;
            pad += n;
        }
        return true;
    }
    void unpad()
    {
        if (!pad) return;
        frames = frames > pad ? frames - pad : 0;
        pad = 0;
        fifo.shrink_len((size_t)frames * ch);
        if (pos > frames) pos = frames;
    }
    bool push(const float *src, UINT32 n)
    {
        if (!n) return true;
        UINT32 nf = 0;
        size_t need_floats = 0;
        if (!tt::checked_add(frames, n, &nf) || !tt::checked_mul((size_t)nf, (size_t)ch, &need_floats))
            return false;
        if (!fifo.resize(need_floats)) return false;
        if (src) memcpy(fifo.data() + (size_t)frames * ch, src, (size_t)n * ch * sizeof(float));
        else memset(fifo.data() + (size_t)frames * ch, 0, (size_t)n * ch * sizeof(float));
        frames = nf;
        return true;
    }
    float *push_space(UINT32 n)
    {
        if (!n) return fifo.data() + (size_t)frames * ch;
        UINT32 nf = 0;
        size_t need_floats = 0;
        if (!tt::checked_add(frames, n, &nf) || !tt::checked_mul((size_t)nf, (size_t)ch, &need_floats))
            return nullptr;
        if (!fifo.resize(need_floats)) return nullptr;
        float *p = fifo.data() + (size_t)frames * ch;
        frames = nf;
        return p;
    }
    bool is_unity(double step) const
    {
        if (step != 1.0 || !(pos >= 0.0) || pos > (double)INT32_MAX) return false;
        return pos == (double)(int)pos;
    }
    /* input frames needed to produce n output frames at this step */
    UINT32 need(UINT32 n, double step) const
    {
        if (is_unity(step)) {
            UINT32 out = 0;
            return tt::checked_add((UINT32)pos, n, &out) ? out : UINT32_MAX;
        }
        double req = pos + (double)(n ? n - 1 : 0) * step + 3.0;
        if (!(req >= 0.0) || req > (double)UINT32_MAX) return UINT32_MAX;
        return (UINT32)req;
    }
    /* the weights of the four frames around a position, for one (float) or four (__m128) */
    template <class T> static __attribute__((always_inline)) inline void cubic(T t, T *c)
    {
        T t2 = t * t, t3 = t2 * t;
        c[0] = -0.5f * t3 + t2 - 0.5f * t;
        c[1] = 1.5f * t3 - 2.5f * t2 + 1.0f;
        c[2] = -1.5f * t3 + 2.0f * t2 + 0.5f * t;
        c[3] = 0.5f * t3 - 0.5f * t2;
    }
    /* one output frame of two or more channels from the four frames at s; c: the weights */
    static __attribute__((always_inline)) inline void taps(float *dst, const float *s, UINT32 ch, __m128 c)
    {
        if (ch == 2) {
            __m128 a = _mm_unpacklo_ps(c, c) * _mm_loadu_ps(s), b = _mm_unpackhi_ps(c, c) * _mm_loadu_ps(s + 4);
            _mm_storel_pi((__m64 *)dst, a + _mm_movehl_ps(a, a) + b + _mm_movehl_ps(b, b));
            return;
        }
        __m128 c0 = _mm_shuffle_ps(c, c, 0x00), c1 = _mm_shuffle_ps(c, c, 0x55), c2 = _mm_shuffle_ps(c, c, 0xAA), c3 = _mm_shuffle_ps(c, c, 0xFF);
        const float *s1 = s + ch, *s2 = s1 + ch, *s3 = s2 + ch;
        UINT32 k = 0;
        for (; k + 4 <= ch; k += 4) _mm_storeu_ps(dst + k, c0 * _mm_loadu_ps(s + k) + c1 * _mm_loadu_ps(s1 + k) + c2 * _mm_loadu_ps(s2 + k) + c3 * _mm_loadu_ps(s3 + k));
        for (; k < ch; k++) dst[k] = c0[0] * s[k] + c1[0] * s1[k] + c2[0] * s2[k] + c3[0] * s3[k];
    }
    /* produces up to n frames; the rest of out stays as it is (silence); returns frames produced and the
     * stream frames the read position passed (not the padding) */
    UINT32 run(float *out, UINT32 n, double step, UINT32 *consumed)
    {
        if (!frames || !ch || !fifo.data()) { if (consumed) *consumed = 0; return 0; }
        UINT32 made = 0;
        double p = pos;
        if (is_unity(step)) {   /* rates match: a copy, exact */
            UINT32 i = (UINT32)(int)p, avail = frames > i ? frames - i : 0;
            made = n < avail ? n : avail;
            if (made) memcpy(out, fifo.data() + (size_t)i * ch, (size_t)made * ch * sizeof(float));
            p += made;
        } else {
            const float *f = fifo.data();
            for (; made + 4 <= n; made += 4) {   /* four output frames at a time, the same operations in the same order */
                double p1 = p + step, p2 = p1 + step, p3 = p2 + step;
                if (!(p >= 1.0) || p3 + 2.0 >= (double)frames) break;
                UINT32 i[4] = { (UINT32)p, (UINT32)p1, (UINT32)p2, (UINT32)p3 };
                __m128 c[4];
                cubic(_mm_setr_ps((float)(p - i[0]), (float)(p1 - i[1]), (float)(p2 - i[2]), (float)(p3 - i[3])), c);
                if (ch == 1) {
                    __m128 s0 = _mm_loadu_ps(f + i[0] - 1), s1 = _mm_loadu_ps(f + i[1] - 1), s2 = _mm_loadu_ps(f + i[2] - 1), s3 = _mm_loadu_ps(f + i[3] - 1);
                    _MM_TRANSPOSE4_PS(s0, s1, s2, s3);
                    _mm_storeu_ps(out + made, c[0] * s0 + c[1] * s1 + c[2] * s2 + c[3] * s3);
                } else {
                    _MM_TRANSPOSE4_PS(c[0], c[1], c[2], c[3]);
                    for (UINT32 k = 0; k < 4; k++) taps(out + (size_t)(made + k) * ch, f + (size_t)(i[k] - 1) * ch, ch, c[k]);
                }
                p = p3 + step;
            }
            for (; made < n; made++) {   /* the last ones */
                if (!(p >= 1.0) || p + 2.0 >= (double)frames) break;
                UINT32 i = (UINT32)p;
                float c[4];
                cubic((float)(p - i), c);
                const float *s0 = f + (size_t)(i - 1) * ch, *s1 = s0 + ch, *s2 = s1 + ch, *s3 = s2 + ch;
                float *dst = out + (size_t)made * ch;
                for (UINT32 k = 0; k < ch; k++) dst[k] = c[0] * s0[k] + c[1] * s1[k] + c[2] * s2[k] + c[3] * s3[k];
                p += step;
            }
        }
        UINT32 drop = p >= 1.0 ? (UINT32)p - 1 : 0;   /* keep one history frame */
        if (drop > frames - 1) drop = frames - 1;
        UINT32 real_end = frames > pad ? frames - pad : 0;
        UINT32 from = pos >= 0.0 ? (pos < (double)real_end ? (UINT32)pos : real_end) : 0;
        UINT32 to = p >= 0.0 ? (p < (double)real_end ? (UINT32)p : real_end) : 0;
        if (drop) {
            memmove(fifo.data(), fifo.data() + (size_t)drop * ch, (size_t)(frames - drop) * ch * sizeof(float));
            frames -= drop;
            fifo.shrink_len((size_t)frames * ch);
            if (pad > frames - 1) pad = frames - 1;   /* the history frame is never removed as padding */
        }
        pos = p - drop;
        if (consumed) *consumed = to > from ? to - from : 0;
        return made;
    }
};
class Engine;
struct Voice;
/* defined in one xaudio2*.cpp file and used by the others */
HRESULT open_device(Voice *v, LPCWSTR device, UINT32 ch, UINT32 rate);
bool parse_src_format(const WAVEFORMATEX *wf, SrcFormat *f);
DWORD default_mask(unsigned ch);
HRESULT xa2_create(IXAudio2 **out, UINT32 flags);
UINT32 buffer_frames(const SrcFormat &f, UINT32 bytes, const XAUDIO2_BUFFER_WMA *wma = nullptr);
void default_matrix(UINT32 sch, DWORD smask, UINT32 dch, DWORD dmask, float *m);
bool filter_ok(const XAUDIO2_FILTER_PARAMETERS *p);
struct Send {
    Voice *dst;
    UINT32 flags;
    std::vector<float> m;
    XAUDIO2_FILTER_PARAMETERS filt = { LowPassFilter, 1.0f, 1.0f };
    std::vector<Svf> fstate;
    std::vector<float> was_m;             /* while the voice is HELD (empty: a send made since) */
    XAUDIO2_FILTER_PARAMETERS was_filt = {};
};
/* Host-side atomic pin for IXAPOParameters: pinning under Engine::lock does zero guest COM calls,
 * and unpinning off-lock runs guest Release() under AppCall (skipping guest calls and deferring
 * delete via retire drain on tt_unwind_ending / tt_nosuspend). */
struct FxParamsBox;
inline FxParamsBox *g_fx_params_retire_head = nullptr;
inline void drain_retired_fx_params();
inline tt_retire_drain_hook g_fx_params_retire_hook = { drain_retired_fx_params, nullptr, 0u, 0u };
__attribute__((constructor)) static void g_fx_params_retire_hook_reg(void)
{
    tt_retire_drain_register(&g_fx_params_retire_hook);
}
struct FxParamsBox {
    LONG refs = 1;
    IXAPOParameters *p;
    FxParamsBox *retired_next = nullptr;
    explicit FxParamsBox(IXAPOParameters *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    static void retire(FxParamsBox *b)
    {
        if (!b) return;
        FxParamsBox *head = __atomic_load_n(&g_fx_params_retire_head, __ATOMIC_RELAXED);
        do { b->retired_next = head; }
        while (!__atomic_compare_exchange_n(&g_fx_params_retire_head, &head, b, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_fx_params_retire_hook);
    }
    void unpin(bool allow_appcall = true)
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IXAPOParameters *u = p;
            if (tt_unwind_ending || tt_nosuspend) {
                p = nullptr;
                retire(this);
            } else {
                delete this;
                drain_retired_fx_params();
            }
            if (u && !tt_unwind_ending) {
                tt_program_call prog;
                if (allow_appcall) { tt::AppCall app; u->Release(); }
                else u->Release();
            }
        }
    }
};
inline void repush_retired_fx_params(void *p)
{
    auto *rem = static_cast<FxParamsBox *>(p);
    if (!rem) return;
    FxParamsBox *tail = rem;
    while (tail->retired_next) tail = tail->retired_next;
    FxParamsBox *h = __atomic_load_n(&g_fx_params_retire_head, __ATOMIC_RELAXED);
    do { tail->retired_next = h; }
    while (!__atomic_compare_exchange_n(&g_fx_params_retire_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_fx_params_retire_hook);
}
inline WINAPI __attribute__((noinline, cold)) void drain_retired_fx_params_slow()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fx_params_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_fx_params, /*at_end=*/true);
    FxParamsBox *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_fx_params_retire_head, (FxParamsBox *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        FxParamsBox *next = nullptr;
        {
            tt::NoStop ns;
            next = list->retired_next;
            repush.held(next);
            list->retired_next = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}
inline void drain_retired_fx_params()
{
    if (__builtin_expect(__atomic_load_n(&g_fx_params_retire_head, __ATOMIC_ACQUIRE) != nullptr, 0))
        drain_retired_fx_params_slow();
}
/* Unwind-safe pin for FxParamsBox (allow_appcall=false only when Engine::lock is still held). */
struct FxParamsPin {
    struct Release { FxParamsBox *b; bool appcall; ~Release() { b->unpin(appcall); } } rel;
    tt_unwind_entry on_unwind;
    static void drop_app(void *p) { static_cast<FxParamsBox *>(p)->unpin(true); }
    static void drop_noapp(void *p) { static_cast<FxParamsBox *>(p)->unpin(false); }
    __attribute__((always_inline)) explicit FxParamsPin(FxParamsBox *box, bool allow_appcall = true)
        : rel{ box, allow_appcall }, on_unwind(box, allow_appcall ? drop_app : drop_noapp) {}
    FxParamsPin(const FxParamsPin &) = delete;
    FxParamsPin &operator=(const FxParamsPin &) = delete;
};
struct Fx {
    IXAPO *xapo;
    FxParamsBox *params;
    bool enabled, inplace, locked;
    UINT32 out_ch;
    int8_t was = -1;   /* enabled while the voice is HELD (-1: an effect set since) */
};
struct MasterClient {
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
};
void release_fx_list(std::vector<Fx> &list);
void release_master_client(MasterClient &mc);
/* Heap-owned vector<Fx> protected by tt::UnwindUndo so guest SEH/longjmp unwinds
 * never leak COM refs or leave XAPOs locked. Keep as a local in the calling frame. */
struct FxHold {
    std::vector<Fx> *v;
    tt::UnwindUndo undo;
    static void drop(void *p)
    {
        auto *box = static_cast<std::vector<Fx> *>(p);
        if (!box) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(box, drop);
            while (!box->empty()) {
                Fx &f = box->back();
                if (f.locked) {
                    f.locked = false;
                    if (f.xapo) { tt_program_call prog; tt::AppCall app; f.xapo->UnlockForProcess(); }
                }
                if (FxParamsBox *pb = f.params) {
                    f.params = nullptr;
                    pb->unpin();
                }
                if (IXAPO *x = f.xapo) {
                    f.xapo = nullptr;
                    tt_program_call prog;
                    tt::AppCall app;
                    x->Release();
                }
                box->pop_back();
            }
            rearm.end();
        }
        delete box;
    }
    [[gnu::always_inline]] FxHold()
        : v(new (std::nothrow) std::vector<Fx>()), undo(v, drop) {}
    [[gnu::always_inline]] ~FxHold()
    {
        if (!v) return;
        if (!v->empty()) release_fx_list(*v);
        undo.end();
        delete v;
    }
    std::vector<Fx> &vec() { return *v; }
    explicit operator bool() const { return v != nullptr; }
    FxHold(const FxHold &) = delete;
    FxHold &operator=(const FxHold &) = delete;
};
/* Inline SSE2 float copy/zero and page probers: zero SysV calls on RT WINAPI XAPO::Process paths (H13A-15). */
inline void copy_floats(float *dst, const float *src, size_t n)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        _mm_storeu_ps(dst + i, _mm_loadu_ps(src + i));
        __asm__ volatile("" : : : "memory");
    }
    for (; i < n; i++) {
        dst[i] = src[i];
        __asm__ volatile("" : : : "memory");
    }
}
inline void zero_floats(float *dst, size_t n)
{
    __m128 z = _mm_setzero_ps();
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        _mm_storeu_ps(dst + i, z);
        __asm__ volatile("" : : : "memory");
    }
    for (; i < n; i++) {
        dst[i] = 0.0f;
        __asm__ volatile("" : : : "memory");
    }
}
/* Non-COMDAT WINAPI out-of-line page probers: keep zero SysV calls / XMM6-15 spills on RT WINAPI paths
 * (H13A-15) while emitting tt_peek_table relocations only in non-COMDAT .text (never in COMDAT callers).
 * Keeping the null/wrap checks inline preserves prologue shrink-wrapping on hot WINAPI callers. */
static WINAPI __attribute__((noinline, noipa, used, cold, section(".text"))) bool probe_r_pages(uintptr_t a, uintptr_t last)
{
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
/* O(1) endpoint probe for SubmitSourceBuffer: validates first & last byte without faulting interior pages. */
static WINAPI __attribute__((noinline, noipa, used, cold, section(".text"))) bool probe_r_ends(uintptr_t a, uintptr_t last)
{
    uint8_t b;
    if (!tt_peek_u8((const void *)a, &b)) return false;
    return (last == a) || tt_peek_u8((const void *)last, &b);
}
static WINAPI __attribute__((noinline, noipa, used)) bool probe_w_pages(uintptr_t a, uintptr_t last)
{
    for (;;) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
static inline bool probe_r(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    return probe_r_pages(a, last);
}
static inline bool probe_r_bounds(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    return probe_r_ends(a, last);
}
static inline bool probe_w(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    return probe_w_pages(a, last);
}
struct DpdsBuf {
    UINT32 *p = nullptr;
    size_t n = 0;
    DpdsBuf() = default;
    DpdsBuf(const DpdsBuf &) = delete;
    DpdsBuf &operator=(const DpdsBuf &) = delete;
    DpdsBuf(DpdsBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    WINAPI __attribute__((noinline, cold)) void free_slow() { free(p); p = nullptr; n = 0; }
    __attribute__((always_inline)) void reset() { if (__builtin_expect(p != nullptr, 0)) free_slow(); }
    __attribute__((always_inline)) DpdsBuf &operator=(DpdsBuf &&o) noexcept
    {
        if (this != &o) { reset(); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    __attribute__((always_inline)) ~DpdsBuf() { reset(); }
    bool assign_copy(const UINT32 *src, size_t cnt, bool *bad_mem = nullptr)
    {
        if (bad_mem) *bad_mem = false;
        reset();
        if (!cnt) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(cnt, sizeof(UINT32), &bytes)) return false;
        UINT32 *buf = (UINT32 *)malloc(bytes);
        if (!buf) return false;
        if (!tt_peek_copy(buf, src, bytes)) {
            free(buf);
            if (bad_mem) *bad_mem = true;
            return false;
        }
        p = buf; n = cnt;
        return true;
    }
    const UINT32 *data() const { return p; }
    UINT32 *data() { return p; }
    size_t size() const { return n; }
    UINT32 operator[](size_t i) const { return p[i]; }
    void swap(DpdsBuf &o) noexcept { std::swap(p, o.p); std::swap(n, o.n); }
};
struct QBuf {
    XAUDIO2_BUFFER b;
    UINT32 total, play_end, loop_begin, loop_end, pos, loops;
    bool started, exit_loop, was_exit;   /* was_exit: exit_loop while the voice is HELD */
    DpdsBuf dpds;   /* xWMA: owned copy of XAUDIO2_BUFFER_WMA::pDecodedPacketCumulativeBytes */
};
/* Fixed-capacity 64-slot ring buffer for Voice::q (XAUDIO2_MAX_QUEUED_BUFFERS == 64):
 * lazily allocated once on first submit so per-frame SubmitSourceBuffer does 0 heap allocs & 0 SysV calls. */
struct QBufRing {
    static constexpr uint32_t CAP = XAUDIO2_MAX_QUEUED_BUFFERS;
    static_assert((CAP & (CAP - 1u)) == 0, "QBufRing CAP must be power of 2");
    QBuf *slots = nullptr;
    uint32_t head = 0, len = 0;
    QBufRing() = default;
    QBufRing(const QBufRing &) = delete;
    QBufRing &operator=(const QBufRing &) = delete;
    ~QBufRing() { clear(); delete[] slots; }
    bool empty() const { return len == 0; }
    size_t size() const { return len; }
    QBuf &front() { return slots[head]; }
    QBuf &back() { return slots[(head + len - 1u) & (CAP - 1u)]; }
    WINAPI __attribute__((noinline, cold)) bool alloc_slow()
    {
        slots = new (std::nothrow) QBuf[CAP]();
        return slots != nullptr;
    }
    __attribute__((always_inline)) bool try_push_back(QBuf &&q)
    {
        if (__builtin_expect(!slots, 0) && !alloc_slow()) return false;
        slots[(head + len) & (CAP - 1u)] = std::move(q);
        len++;
        return true;
    }
    void pop_front()
    {
        if (!len) return;
        slots[head].dpds.reset();
        head = (head + 1u) & (CAP - 1u);
        len--;
    }
    void pop_back()
    {
        if (!len) return;
        len--;
        slots[(head + len) & (CAP - 1u)].dpds.reset();
    }
    void clear() { while (len) pop_front(); }
    struct Iter {
        QBuf *slots;
        uint32_t head, idx;
        QBuf &operator*() const { return slots[(head + idx) & (CAP - 1u)]; }
        Iter &operator++() { idx++; return *this; }
        bool operator!=(const Iter &o) const { return idx != o.idx; }
    };
    Iter begin() { return { slots, head, 0 }; }
    Iter end() { return { slots, head, len }; }
};
enum Kind { SOURCE, SUBMIX, MASTER };

struct SendList {
    std::vector<Send> v;
    inline void swap(std::vector<Send> &other);
    inline void clear();
    inline void erase_at(size_t i);
    inline ~SendList();
    bool empty() const { return v.empty(); }
    size_t size() const { return v.size(); }
    Send &operator[](size_t i) { return v[i]; }
    const Send &operator[](size_t i) const { return v[i]; }
    auto begin() { return v.begin(); }
    auto end() { return v.end(); }
    auto begin() const { return v.begin(); }
    auto end() const { return v.end(); }
};
/* what operation sets change, beside sends, effects and loops */
struct Settings {
    float vol = 1.0f, ratio = 1.0f, chvol[XAUDIO2_MAX_AUDIO_CHANNELS];
    XAUDIO2_FILTER_PARAMETERS filt = { LowPassFilter, 1.0f, 1.0f };
    bool started = false;
    int tails = 0;   /* stopped with XAUDIO2_PLAY_TAILS: passes that the effects still run when nothing is heard */
};
constexpr int TAIL_PASSES = 250;   /* shortcut: 2.5 s, FXEcho pauses for 2; an effect of a program with a longer pause would need more */
struct Voice : Settings {
    /* TO_COME: the pass that runs has not come to this voice yet. HELD: it goes by `was` (Engine::hold) */
    enum : uint8_t { TO_COME = 1, HELD = 2 };
    uint8_t walk = 0;
    Settings was;
    const Settings &now() const { return walk & HELD ? was : *this; }
    Kind kind;
    Engine *e;
    IXAudio2Voice *iface;
    UINT32 flags = 0, in_ch = 0, in_rate = 0, out_ch = 0, stage = 0, fx_rate = 0;
    DWORD in_mask = 0;
    std::vector<Svf> fstate;
    SendList sends;
    std::vector<Fx> fx;
    FloatBuf in, a, b, tmp, mix_buf;   /* input mix (submix/master), work buffers */
    /* source voices */
    SrcFormat fmt;
    IXAudio2VoiceCallback *cb = nullptr;
    float max_ratio = 2.0f;
    QBufRing q;
    std::vector<void *> flushed;   /* OnBufferEnd for these at the next pass */
    Resampler rs;
    UINT64 played = 0;
    /* Lock-free seqlock snapshot for 0-spill SourceVoice::GetState (updated under Engine::lock). */
    uint32_t state_seq = 0;
    void *state_ctx = nullptr;
    UINT32 state_qsz = 0;
    alignas(8) UINT64 state_played = 0;
    __attribute__((always_inline)) void publish_state()
    {
        void *ctx = q.empty() ? nullptr : q.front().b.pContext;
        UINT32 qsz = (UINT32)q.size();
        UINT64 pl = played;
        uint32_t s = __atomic_load_n(&state_seq, __ATOMIC_RELAXED);
        __atomic_store_n(&state_seq, s + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&state_ctx, ctx, __ATOMIC_RELAXED);
        __atomic_store_n(&state_qsz, qsz, __ATOMIC_RELAXED);
        __atomic_store_n(&state_played, pl, __ATOMIC_RELAXED);
        __atomic_store_n(&state_seq, s + 2, __ATOMIC_RELEASE);
    }
    int cached_block = -1;
    const BYTE *cached_data = nullptr;
    FloatBuf blockbuf;
    /* compressed sources: the decoder, the decoded frames from cbase on, the next packet to decode */
    tt_xa_codec *codec = nullptr;
    FloatBuf cache;
    UINT64 cbase = 0;
    UINT32 next_pkt = 0;
    const BYTE *cdata = nullptr;
    bool ceof = false;
    /* mastering voice */
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    UINT32 bufsize = 0;
    bool lost = false;   /* the device went away; OnCriticalError was sent */
    /* destroyed during a processing pass (from a callback on the engine thread): out of Engine::voices,
     * no more callbacks or processing, freed at the end of the pass (Engine::doomed) */
    bool dead = false;
    Voice *next_doomed = nullptr;
    uint32_t send_refcount = 0;        /* number of active sends targeting this voice */
    uint32_t pending_refs = 0;         /* queued Pending ops referencing this voice as v or d */
    void (*free_iface)(IXAudio2Voice *) = nullptr;   /* frees the interface object (VoiceImpl subclass) */
    Voice() { for (float &v : chvol) v = 1.0f; }
    /* Pre-size DSP buffers off the real-time audio thread for normal 10 ms quantum/channel counts. */
    inline void presize_dsp(UINT32 out_r, bool has_fx);
};
inline void SendList::swap(std::vector<Send> &other)
{
    for (const Send &s : v) if (s.dst) s.dst->send_refcount--;
    v.swap(other);
    for (const Send &s : v) if (s.dst) s.dst->send_refcount++;
}
inline void SendList::clear()
{
    for (const Send &s : v) if (s.dst) s.dst->send_refcount--;
    v.clear();
}
inline void SendList::erase_at(size_t i)
{
    if (v[i].dst) v[i].dst->send_refcount--;
    v.erase(v.begin() + (ptrdiff_t)i);
}
inline SendList::~SendList() { clear(); }
struct VoiceList {
    std::vector<Voice *> v;
    std::unordered_map<const Voice *, size_t> idx;
    std::unordered_map<const IXAudio2Voice *, Voice *> by_iface;
    bool try_push_back(Voice *x)
    {
        if (!tt::try_vec_grow(v, v.size() + 1)) return false;
        size_t n1 = 0, n2 = 0, total = 0;
        if ((idx.find(x) == idx.end() && !tt::hash_insert_probe_bytes(idx, &n1)) ||
            (x->iface && by_iface.find(x->iface) == by_iface.end() && !tt::hash_insert_probe_bytes(by_iface, &n2)) ||
            __builtin_add_overflow(n1, n2, &total) ||
            (total && !tt::try_alloc_probe(total)))
            return false;
        idx[x] = v.size();
        if (x->iface) by_iface[x->iface] = x;
        v.push_back(x);
        return true;
    }
    void push_back(Voice *x)
    {
        idx[x] = v.size();
        if (x->iface) by_iface[x->iface] = x;
        v.push_back(x);
    }
    void swap_pop(Voice *x)
    {
        auto it = idx.find(x);
        if (it == idx.end()) return;
        size_t pos = it->second;
        idx.erase(it);
        if (x->iface) by_iface.erase(x->iface);
        Voice *last = v.back();
        v.pop_back();
        if (pos < v.size()) {
            v[pos] = last;
            idx[last] = pos;
        }
    }
    void clear() { v.clear(); idx.clear(); by_iface.clear(); }
    bool contains(const Voice *x) const { return idx.find(x) != idx.end(); }
    Voice *find_iface(const IXAudio2Voice *i) const
    {
        auto it = by_iface.find(i);
        return it == by_iface.end() ? nullptr : it->second;
    }
    bool empty() const { return v.empty(); }
    size_t size() const { return v.size(); }
    Voice *back() const { return v.back(); }
    Voice *operator[](size_t i) const { return v[i]; }
    auto begin() { return v.begin(); }
    auto end() { return v.end(); }
    auto begin() const { return v.begin(); }
    auto end() const { return v.end(); }
};
/* an operation kept for CommitChanges: the voices it touches (destroying either drops it) */
enum PendingOp : uint8_t {
    OP_FX_PARAMS, OP_FILTER, OP_OUT_FILTER, OP_VOL, OP_CHVOL, OP_MATRIX,
    OP_FX_ENABLE, OP_START, OP_STOP, OP_EXIT_LOOP, OP_RATIO
};
struct Pending {
    UINT32 opset = 0;
    uint64_t seq = 0;
    Voice *v = nullptr, *d = nullptr;
    bool dropped = false;
    PendingOp op = OP_START;
    UINT32 idx = 0;    /* effect index, or float count for OP_CHVOL / OP_MATRIX */
    UINT32 size = 0;   /* byte count for OP_FX_PARAMS */
    bool flag = false;
    float fval = 0.0f;
    XAUDIO2_FILTER_PARAMETERS filt = {};
    /* inline storage covers up to 8x8 output matrices (64 floats) and <=256 B effect params with 0 heap allocs */
    union {
        float fbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
        BYTE bbuf[XAUDIO2_MAX_AUDIO_CHANNELS * sizeof(float)];
    };
    std::vector<float> fbig;
    tt::TryBuf bbig;
};
/* engine-thread snapshot of a voice's sends for unlocked DSP mixing */
struct SendSnap {
    Voice *dst;
    UINT32 flags;
    XAUDIO2_FILTER_PARAMETERS filt;
    size_t m_off, m_len;
    size_t send_idx;   /* index into v->sends for fstate (pinned while dsp_busy == v) */
};
/* Recursive 0-spill engine lock backed by tt::CallMutex (inline CAS fast path; WINAPI cold contention wait)
 * and its owner's recursion depth (changed only by the owner, under the lock): wait_idle drops a depth-1 lock. */
struct EngineEntry : tt_unwind_entry {
    __attribute__((always_inline)) explicit EngineEntry(void (*drop)(void *)) : tt_unwind_entry(nullptr, drop) {}
    __attribute__((always_inline)) ~EngineEntry() = default;
    __attribute__((always_inline)) void held(void *obj) { if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = obj; }
};
struct EngineLock {
    tt::CallMutex m;
    int depth = 0;
    EngineEntry *entry = nullptr;   /* of the hold that took it */
    WINAPI __attribute__((noinline, cold)) void acquire_slow()
    {
        for (;;) {
            if (m.wait()) return;
            tt_nosuspend_leave();
            tt_nosuspend_enter();
            if (m.try_lock()) return;
        }
    }
    __attribute__((always_inline)) void acquire()
    {
        tt_nosuspend_enter();
        if (__builtin_expect(!m.try_lock(), 0)) acquire_slow();
        depth++;
    }
    __attribute__((always_inline)) void release()
    {
        depth--;
        m.unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (--tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                tt_unwind_leave_ms();
        }
    }
};
class EngineHold {
    struct Hold { EngineLock &l; __attribute__((always_inline)) ~Hold() { l.release(); } } hold_;
    EngineEntry on_unwind_;   /* gone before the release: a thread that was ended stops in there and runs what is listed */
public:
    __attribute__((always_inline)) explicit EngineHold(EngineLock &l)
        : hold_{ (l.acquire(), l) }, on_unwind_([](void *p) { if (auto *e = static_cast<EngineLock *>(p)) { e->depth--; e->m.unlock(); if (tt_nosuspend > 0) tt_nosuspend_leave(); } })
    {
        on_unwind_.held(&l);
        on_unwind_.set_region(true);
        if (l.depth == 1) l.entry = &on_unwind_;
    }
    __attribute__((always_inline)) ~EngineHold() = default;
    EngineHold(const EngineHold &) = delete;
    EngineHold &operator=(const EngineHold &) = delete;
};
/* the lock, held once, given back for a call of the program or a wait. The hold's entry holds nothing meanwhile: a call that
 * does not come back (a jump, an exception, an ended thread) gave the lock back a second time, and the depth stayed wrong */
class EngineFree {
    EngineLock &l_;
    EngineEntry *entry_;
public:
    explicit EngineFree(EngineLock &l) : l_(l), entry_(l.entry) { entry_->set_region(false); entry_->held(nullptr); l_.release(); }
    ~EngineFree() { l_.acquire(); l_.entry = entry_; entry_->held(&l_); entry_->set_region(true); }
    EngineFree(const EngineFree &) = delete;
    EngineFree &operator=(const EngineFree &) = delete;
};
class Engine {
public:
    EngineLock lock;
    VoiceList voices;   /* O(1) membership + swap-pop removal */
    Voice *master = nullptr;
    std::vector<IXAudio2EngineCallback *> cbs;
    std::unordered_map<UINT32, std::vector<Pending>> pending_by_opset;   /* operation sets indexed by opset ID */
    size_t pending_count = 0;
    uint64_t pending_seq = 0;
    /* CommitChanges running (innermost first): the operations it runs, so a voice destroyed meanwhile
     * drops its own. On the heap: an effect's SetParameters may leave the call by a jump. spare_commit: one to use again */
    struct CommitScope { Engine *e; std::vector<Pending> due; CommitScope *prev; } *committing = nullptr, *spare_commit = nullptr;
    pthread_mutex_t commit_mx = PTHREAD_MUTEX_INITIALIZER;   /* leaf lock after Engine::lock: guards committing/spare_commit */
    static void retire_commit_scope(CommitScope *scope);     /* defined in xaudio2.cpp (non-COMDAT single TU) */
    /* the processing pass: the voices it walks, the submixes in stage order, voices destroyed during it
     * (reused buffers: no allocation per pass once they have grown) */
    std::vector<Voice *> sorted_subs;   /* active submix voices kept in stage order on create/destroy */
    std::vector<Voice *> order, subs;
    Voice *doomed = nullptr;   /* intrusive list: zero allocs when DestroyVoice runs during a pass */
    std::vector<IXAudio2EngineCallback *> pass_cbs;   /* the engine callbacks of this pass (callbacks may unregister) */
    std::vector<SendSnap> snap_sends;  /* reused by unlocked mix_to_sends */
    std::vector<float> snap_mat;       /* reused flattened send matrices */
    bool running = true, quit = false, in_pass = false;
    bool self_delete = false;   /* the final Release came from a callback: the engine thread frees the engine */
    UINT64 pass = 0;
    UINT32 glitches = 0;
    /* GetPerformanceData, in cycles of the TSC: when it was last called, spent in passes since, the pass that runs (0: none) */
    UINT64 perf_since = __builtin_ia32_rdtsc(), pass_cycles = 0, pass_tsc = 0;
    UINT32 pass_min = 0, pass_max = 0;
    void count_pass() { UINT64 t = __builtin_ia32_rdtsc(); if (t > pass_tsc) pass_cycles += t - pass_tsc; pass_tsc = t; }
    HANDLE thread = nullptr, wake = nullptr, dev_event = nullptr;
    alignas(8) uint64_t engine_fid = 0;   /* per-fiber identity of the engine worker (swapped on SwitchToFiber) */
    bool mta_held = false;   /* XAudio2 holds the process COM MTA alive while an engine exists (Windows 11) */
    /* Application code (voice and engine callbacks, XAPO Process) and voice DSP math (decode, resample,
     * filter, mix, WASAPI render calls) run on the engine thread WITHOUT the lock, so API calls from
     * other threads never stall on a 10 ms DSP pass or callback. Set under the lock by the engine
     * thread: cb_busy = the voice or engine callback being called, fx_busy = the voice whose effect
     * chain runs, dsp_busy = the voice whose unlocked DSP/WASAPI work is in flight. DestroyVoice,
     * UnregisterForCallbacks, effect chain / send / flush / sample-rate changes from other threads
     * wait (wait_idle) until it is no longer theirs; hot per-frame parameter updates just take the lock. */
    const void *cb_busy = nullptr;
    const void *fx_busy = nullptr;
    const void *dsp_busy = nullptr;
    int busy_waiters = 0;   /* under lock */
    pthread_mutex_t busy_mx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t busy_cv = PTHREAD_COND_INITIALIZER;
    pthread_mutex_t stream_mx = PTHREAD_MUTEX_INITIALIZER;   /* serializes off-lock IAudioClient::Start/Stop (order: stream_mx -> lock) */

    Engine() = default;
    bool init()
    {
        auto create_ev = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))TT_XA2_CACHED_BUILTIN_("kernel32", "CreateEventW");
        if (!create_ev) return false;
        wake = create_ev(nullptr, FALSE, FALSE, nullptr);
        dev_event = create_ev(nullptr, FALSE, FALSE, nullptr);
        if (!wake || !dev_event) return false;
        DWORD err = 0;
        thread = tt_thread_create_native((void *)+[](void *p) WINAPI -> DWORD {
            Engine *e = (Engine *)p;
            __atomic_store_n(&e->engine_fid, tt_fiber_id(), __ATOMIC_RELEASE);
            e->run();
            __atomic_store_n(&e->engine_fid, (uint64_t)0, __ATOMIC_RELEASE);
            bool own;
            { EngineHold l(e->lock); own = e->self_delete; }
            if (own) Engine::destroy(e);   /* else the owner waits for this thread, then frees the engine */
            return 0;
        }, this, &err);
        if (!thread) return false;
        mta_held = true;
        tt_com_mta_usage(1);
        return true;
    }
    IAudioClient_ *pin_master_client(bool *want_run)
    {
        EngineHold l(lock);
        if (!master || !master->client) return nullptr;
        IAudioClient_ *cl = master->client;
        cl->AddRef();
        *want_run = running && !quit;
        return cl;
    }
    /* Synchronizes WASAPI render stream state OFF Engine::lock so PipeWire stalls never block the engine. */
    void sync_master_stream()
    {
        IAudioClient_ *cl = nullptr;
        {
            tt::SysvScopedLock sl(stream_mx);
            bool want_run = false;
            cl = pin_master_client(&want_run);
            if (cl) {
                if (want_run) cl->Start();
                else cl->Stop();
            }
        }
        if (cl) cl->Release();
    }
    /* the owner's final Release. From a callback (the engine thread, inside a pass) the engine cannot be
     * freed under its own stack, nor wait for itself: the thread stops after the callback and frees it.
     * Elsewhere: waits for the engine thread (a callback blocked on a lock the caller holds deadlocks,
     * as on Windows; freeing under it after a timeout was a use-after-free). */
    void close()
    {
        if (on_engine_thread()) {
            EngineHold l(lock);
            quit = self_delete = true;
            return;
        }
        Engine::destroy(this);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Engine *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        { EngineHold l(self->lock); self->quit = true; }
        auto close_h = (BOOL (WINAPI *)(HANDLE))TT_XA2_CACHED_BUILTIN_("kernel32", "CloseHandle");
        if (HANDLE th = self->thread) {
            if (!self->self_delete) {
                k32_set_event(self->wake);
                if (!tt_process_only_exiter())
                    k32_wait_single(th, 0xFFFFFFFF /* INFINITE */);
            }
            self->thread = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (close_h) close_h(th);
        }
        while (!self->voices.empty()) {
            Voice *v = self->voices.back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            self->destroy(v, true);
        }
        if (HANDLE ev = self->dev_event) {
            self->dev_event = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (close_h) close_h(ev);
        }
        if (HANDLE ev = self->wake) {
            self->wake = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (close_h) close_h(ev);
        }
        if (self->mta_held) {
            self->mta_held = false;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_com_mta_usage(-1);
        }
        retry.end();
        delete self;
    }
    ~Engine()
    {
        CommitScope *sp = nullptr;
        {
            tt::SysvScopedLock cl(commit_mx);
            sp = spare_commit;
            spare_commit = nullptr;
            for (CommitScope *c = committing; c; c = c->prev)
                __atomic_store_n(&c->e, (Engine *)nullptr, __ATOMIC_RELEASE);
            committing = nullptr;
        }
        delete sp;
        pthread_mutex_destroy(&commit_mx);
        pthread_mutex_destroy(&stream_mx);
        pthread_cond_destroy(&busy_cv);
        pthread_mutex_destroy(&busy_mx);
    }

    /* runs a deferred Pending operation under lock */
    void run_pending(Pending &p)
    {
        Voice *v = p.v;
        switch (p.op) {
        case OP_FX_PARAMS:
            if (p.idx < v->fx.size() && v->fx[p.idx].params) {
                FxParamsBox *params = v->fx[p.idx].params;
                params->pin();
                const BYTE *data = p.size <= sizeof p.bbuf ? p.bbuf : (const BYTE *)p.bbig.data();
                UINT32 sz = p.size;
                /* Stage in guest heap so guest IXAPOParameters::SetParameters never receives host heap pointers. */
                auto invoke = [&](bool allow_appcall) {
                    FxParamsPin pin(params, allow_appcall);
                    void *gbuf = tt_heap_alloc(sz ? sz : 1u, sz == 0);
                    if (!gbuf) return;
                    if (sz) memcpy(gbuf, data, sz);
                    tt::UnwindUndo gbuf_undo(gbuf, [](void *q) { tt_heap_free(q); }, false);
                    {
                        tt_program_call prog;
                        if (allow_appcall) {
                            tt::AppCall app;
                            params->p->SetParameters(gbuf, sz);
                        } else {
                            params->p->SetParameters(gbuf, sz);
                        }
                    }
                    gbuf_undo.end();
                    tt_heap_free(gbuf);
                };
                if (lock.depth == 1) { EngineFree out(lock); invoke(true); }
                else invoke(false);
            }
            break;
        case OP_FILTER: v->filt = p.filt; break;
        case OP_OUT_FILTER:
            for (Send &x : v->sends) if (x.dst == p.d) x.filt = p.filt;
            break;
        case OP_VOL: v->vol = p.fval; break;
        case OP_CHVOL:
            if (p.idx <= XAUDIO2_MAX_AUDIO_CHANNELS) memcpy(v->chvol, p.fbuf, p.idx * sizeof(float));
            break;
        case OP_MATRIX: {
            const float *src = p.idx <= XAUDIO2_MAX_AUDIO_CHANNELS ? p.fbuf : p.fbig.data();
            for (Send &x : v->sends) if (x.dst == p.d && x.m.size() == p.idx) memcpy(x.m.data(), src, (size_t)p.idx * sizeof(float));
            break;
        }
        case OP_FX_ENABLE:
            if (p.idx < v->fx.size()) v->fx[p.idx].enabled = p.flag;
            break;
        case OP_START: v->started = true; v->tails = 0; break;
        case OP_STOP: v->started = false; v->tails = p.flag ? TAIL_PASSES : 0; break;
        case OP_EXIT_LOOP:
            if (!v->q.empty()) v->q.front().exit_loop = true;
            break;
        case OP_RATIO: v->ratio = p.fval; break;
        }
    }
    bool reserve_snap(size_t n_sends, size_t n_mat)
    {
        if (__atomic_load_n(&dsp_busy, __ATOMIC_ACQUIRE)) return true;
        return (n_sends <= snap_sends.capacity() || tt::try_vec_grow(snap_sends, n_sends)) &&
               (n_mat <= snap_mat.capacity() || tt::try_vec_grow(snap_mat, n_mat));
    }
    void add_submix_sorted(Voice *v)
    {
        auto it = std::upper_bound(sorted_subs.begin(), sorted_subs.end(), v->stage,
            [](UINT32 st, const Voice *x) { return st < x->stage; });
        sorted_subs.insert(it, v);
    }
    void remove_submix_sorted(Voice *v)
    {
        auto it = std::find(sorted_subs.begin(), sorted_subs.end(), v);
        if (it != sorted_subs.end()) sorted_subs.erase(it);
    }
    Pending *push_pending(UINT32 opset, Voice *v, Voice *d, PendingOp op)
    {
        auto it = pending_by_opset.find(opset);
        bool created = false;
        if (it == pending_by_opset.end()) {
            if (!tt::try_hash_insert_probe(pending_by_opset)) return nullptr;
            it = pending_by_opset.try_emplace(opset).first;
            created = true;
        }
        auto &vec = it->second;
        if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
            if (created) pending_by_opset.erase(it);
            return nullptr;
        }
        vec.emplace_back();
        Pending &p = vec.back();
        p.opset = opset; p.seq = ++pending_seq; p.v = v; p.d = d; p.op = op;
        pending_count++;
        if (v) v->pending_refs++;
        if (d) d->pending_refs++;
        return &p;
    }
    /* the pass that runs still sees this voice as it is now */
    static void hold(Voice *v)
    {
        if (v->walk & Voice::HELD) return;
        v->walk |= Voice::HELD;
        v->was = *v;
        for (Send &s : v->sends) {
            if (tt::try_vec_grow(s.was_m, s.m.size())) s.was_m = s.m;
            else s.was_m.clear();
            s.was_filt = s.filt;
        }
        for (Fx &f : v->fx) f.was = f.enabled;
        if (!v->q.empty()) v->q.front().was_exit = v->q.front().exit_loop;
    }
    /* A set takes effect in one pass: when the pass that runs has already come to one of its voices, all of them wait for the
     * next (they started 10 ms apart, and stayed so). The parameters of effects are the effect's own: they change at once */
    static void hold_set(std::vector<Pending> &due)
    {
        Voice *first = nullptr;
        bool several = false, late = false;
        for (Pending &p : due) {
            if (p.dropped || p.op == OP_FX_PARAMS) continue;
            if (!first) first = p.v;
            several |= p.v != first;
            late |= p.v->walk != Voice::TO_COME;   /* (one that waits already makes the others wait) */
        }
        if (several && late) for (Pending &p : due) if (!p.dropped && p.op != OP_FX_PARAMS) hold(p.v);
    }
    HRESULT commit(UINT32 opset)
    {
        EngineHold l(lock);
        if (pending_count == 0) return S_OK;
        if (opset != 0 /* XAUDIO2_COMMIT_ALL */ && pending_by_opset.find(opset) == pending_by_opset.end())
            return S_OK;
        CommitScope *scope = nullptr;
        {
            tt::SysvScopedLock cl(commit_mx);
            scope = spare_commit;
            spare_commit = nullptr;
        }
        if (!scope) scope = new (std::nothrow) CommitScope;
        if (!scope) return E_OUTOFMEMORY;
        std::vector<Pending> &due = scope->due;
        if (opset != 0 /* XAUDIO2_COMMIT_ALL */) {
            auto it = pending_by_opset.find(opset);
            if (it != pending_by_opset.end()) {
                due.swap(it->second);
                pending_count -= due.size();
                pending_by_opset.erase(it);
            }
        } else if (pending_by_opset.size() == 1) {
            due.swap(pending_by_opset.begin()->second);
            pending_by_opset.clear();
            pending_count = 0;
        } else {
            due.clear();
            if (!tt::try_vec_grow(due, pending_count)) {
                {
                    tt::SysvScopedLock cl(commit_mx);
                    if (!spare_commit) { spare_commit = scope; scope = nullptr; }
                }
                delete scope;
                return E_OUTOFMEMORY;
            }
            for (auto &kv : pending_by_opset)
                for (Pending &p : kv.second) due.push_back(std::move(p));
            pending_by_opset.clear();
            pending_count = 0;
            std::sort(due.begin(), due.end(), [](const Pending &a, const Pending &b) { return a.seq < b.seq; });
        }
        for (const Pending &p : due) {
            if (p.v && p.v->pending_refs) p.v->pending_refs--;
            if (p.d && p.d->pending_refs) p.d->pending_refs--;
        }
        __atomic_store_n(&scope->e, this, __ATOMIC_RELEASE);
        {
            tt::SysvScopedLock cl(commit_mx);
            scope->prev = committing;   /* an effect's SetParameters may call back in */
            committing = scope;
        }
        {
            tt_unwind_entry on_unwind(scope, commit_end);
            /* SetParameters runs without the lock: first, so that no pass comes between the others */
            for (Pending &p : due) if (!p.dropped && p.op == OP_FX_PARAMS) run_pending(p);
            if (in_pass) hold_set(due);
            for (Pending &p : due) if (!p.dropped && p.op != OP_FX_PARAMS) run_pending(p);
        }
        {
            tt::SysvScopedLock cl(commit_mx);
            for (CommitScope **pp = &committing; *pp; pp = &(*pp)->prev)
                if (*pp == scope) { *pp = scope->prev; break; }
            scope->prev = nullptr;
        }
        scope->due.clear();
        CommitScope *drop = nullptr;
        {
            tt::SysvScopedLock cl(commit_mx);
            if (!spare_commit) spare_commit = scope;
            else drop = scope;
        }
        delete drop;
        return S_OK;
    }
    static void commit_end(void *p)
    {
        CommitScope *scope = (CommitScope *)p;
        if (!scope) return;
        Engine *e = __atomic_load_n(&scope->e, __ATOMIC_ACQUIRE);
        if (tt_unwind_ending || tt_nosuspend) {
            if (e) {
                tt::PlainLock cl(e->commit_mx);
                for (CommitScope **pp = &e->committing; *pp; pp = &(*pp)->prev)
                    if (*pp == scope) { *pp = scope->prev; break; }
                scope->prev = nullptr;
                __atomic_store_n(&scope->e, (Engine *)nullptr, __ATOMIC_RELEASE);
            }
            retire_commit_scope(scope);
            return;
        }
        if (!e) { delete scope; return; }   /* (left by a jump that nobody reported in time: the engine is gone) */
        {
            tt::SysvScopedLock cl(e->commit_mx);
            for (CommitScope **pp = &e->committing; *pp; pp = &(*pp)->prev)
                if (*pp == scope) { *pp = scope->prev; break; }
            scope->prev = nullptr;
        }
        scope->due.clear();
        CommitScope *drop = nullptr;
        {
            tt::SysvScopedLock cl(e->commit_mx);
            if (!e->spare_commit) e->spare_commit = scope;
            else drop = scope;
        }
        delete drop;
    }

    Voice *find(IXAudio2Voice *i)
    {
        Voice *v = voices.find_iface(i);
        return (v && !v->dead) ? v : nullptr;
    }
    bool alive(Voice *v)
    {
        return voices.contains(v) && !v->dead;
    }
    bool used_as_output(Voice *d)
    {
        return d && d->send_refcount != 0;
    }
    bool has_other_voices(Voice *v)
    {
        if (voices.size() > (voices.contains(v) ? 1u : 0u)) return true;
        if (Voice *dv = (Voice *)__atomic_load_n(&dsp_busy, __ATOMIC_ACQUIRE))
            for (Voice *o = doomed; o; o = o->next_doomed) if (o == dv && o != v) return true;
        return false;
    }
    bool on_engine_thread()
    {
        uint64_t eid = __atomic_load_n(&engine_fid, __ATOMIC_ACQUIRE);
        return eid != 0 && tt_fiber_id() == eid;
    }
    static void clear_all_busy_unwind(void *p)
    {
        if (!p) return;
        Engine *e = static_cast<Engine *>(p);
        __atomic_store_n(&e->cb_busy, nullptr, __ATOMIC_SEQ_CST);
        __atomic_store_n(&e->fx_busy, nullptr, __ATOMIC_SEQ_CST);
        __atomic_store_n(&e->dsp_busy, nullptr, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&e->busy_waiters, __ATOMIC_SEQ_CST) > 0) {
            tt::PlainLock pl(e->busy_mx);
            pthread_cond_broadcast(&e->busy_cv);
        }
    }
    /* engine thread, lock held exactly once (run()): drops the lock around application code f */
    template <class F> void callout(F f)
    {
        if (on_engine_thread() && (cb_busy || fx_busy || dsp_busy)) {
            tt::UnwindUndo busy_undo(this, clear_all_busy_unwind, /*at_end=*/true);
            EngineFree out(lock);
            f();
            return;
        }
        EngineFree out(lock);
        f();
    }
    void set_busy(const void **slot, const void *obj) { __atomic_store_n(slot, obj, __ATOMIC_RELEASE); }
    void clear_busy(const void **slot)
    {
        __atomic_store_n(slot, nullptr, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&busy_waiters, __ATOMIC_SEQ_CST) > 0) {
            tt::SysvScopedLock bl(busy_mx);
            pthread_cond_broadcast(&busy_cv);
        }
    }
    bool engine_gone() const
    {
        return tt_process_only_exiter() || !thread || !k32_wait_single(thread, 0);
    }
    /* a voice callback (none for a destroyed voice; cb read under the lock) */
    template <class F> void voice_cb(Voice *v, F f)
    {
        if (!v->cb || v->dead || quit) return;
        IXAudio2VoiceCallback *cb = v->cb;
        set_busy(&cb_busy, v);
        callout([&]() { tt_program_call prog; f(cb); });
        clear_busy(&cb_busy);
    }
    /* any thread but the engine's: returns (locked) once the engine thread
     * runs no callback (cbs) / effect (fx) / unlocked DSP (dsp) of obj; from the engine thread itself
     * (obj's own callback) it cannot wait and returns at once */
    void wait_idle(const void *obj, bool cbs, bool fx, bool dsp = false)
    {
        auto busy = [&]() {
            return (cbs && __atomic_load_n(&cb_busy, __ATOMIC_ACQUIRE) == obj) ||
                   (fx && __atomic_load_n(&fx_busy, __ATOMIC_ACQUIRE) == obj) ||
                   (dsp && __atomic_load_n(&dsp_busy, __ATOMIC_ACQUIRE) == obj);
        };
        if (!obj || !busy() || on_engine_thread()) return;
        if (lock.depth > 1) {
            /* held recursively (app code run under the lock, e.g. an XAPO's SetParameters or
             * UnlockForProcess, called back in): unlocking once leaves the lock held, the engine thread
             * could never take it back after the callback, and both would hang for good (review 238 L1) */
            TT_FIXME("xaudio2: wait for a running callback with the engine lock held recursively; not waiting\n");
            return;
        }
        /* ExitProcess ended the engine thread before DLL_PROCESS_DETACH: it was waited for until the watchdog ended the process.
         * What it was busy with stays as it is (in_pass: a voice destroyed now is never freed, it may be half changed) */
        if (engine_gone()) return;
        __atomic_fetch_add(&busy_waiters, 1, __ATOMIC_SEQ_CST);
        tt_unwind_entry on_unwind(this, [](void *p) { __atomic_fetch_sub(&static_cast<Engine *>(p)->busy_waiters, 1, __ATOMIC_SEQ_CST); });
        while (busy() && !engine_gone()) {   /* the engine may have started another one meanwhile */
            EngineFree out(lock);
            tt::SysvScopedLock bl(busy_mx);
            if (busy() && !tt_process_only_exiter()) tt_cond_wait_look(&busy_cv, &busy_mx);
        }
        __atomic_fetch_sub(&busy_waiters, 1, __ATOMIC_SEQ_CST);
    }
    void destroy(Voice *v, bool force);
    void destroy_locked(Voice *v, bool force, std::vector<Fx> &fx_out, MasterClient &client_out);
    void free_voice_mem(Voice *v);
    void drain_doomed();
    void device_lost();

    void run();
    void process_pass(float *out, UINT32 frames);
    void process_source(Voice *v);
    void process_mix(Voice *v, float *master_out, UINT32 master_frames);
    void snapshot_sends(Voice *v);
    void mix_to_sends_unlocked(Voice *v, float *buf, UINT32 frames, UINT32 ch);
    bool apply_fx(Voice *v, FloatBuf *&buf, UINT32 frames, UINT32 *ch);
    void mix_fx(Voice *v, UINT32 n);
    UINT32 out_rate(Voice *v) { return v->sends.empty() ? (v->kind == MASTER ? v->in_rate : v->in_rate) : v->sends[0].dst->in_rate; }
    bool decode(Voice *v, UINT32 need);
    UINT32 bytes_required(Voice *v, UINT32 need);
};
inline void Voice::presize_dsp(UINT32 out_r, bool has_fx)
{
    UINT32 orate = out_r ? out_r : in_rate;
    UINT32 in_q = in_rate / 100u + 4u;
    UINT32 out_q = orate / 100u + 2u;
    UINT32 mch = out_ch > in_ch ? out_ch : in_ch;
    size_t sz = 0;
    if (flags & XAUDIO2_VOICE_USEFILTER) {
        if (fstate.size() < in_ch && tt::try_vec_grow(fstate, in_ch)) fstate.resize(in_ch);
    }
    if (kind == SOURCE) {
        if (tt::checked_mul((size_t)out_q, (size_t)mch, &sz)) a.reserve(sz);
        if (has_fx && tt::checked_mul((size_t)out_q, (size_t)mch, &sz)) b.reserve(sz);
        if (tt::checked_mul((size_t)in_q, (size_t)in_ch, &sz)) rs.fifo.reserve(sz);
        if (fmt.tag == 2 && fmt.spb && tt::checked_mul((size_t)fmt.spb, (size_t)fmt.ch, &sz)) blockbuf.reserve(sz);
        if (compressed(fmt)) {
            size_t cframes = std::max<size_t>((size_t)in_rate / 10u, 8192u);
            if (tt::checked_mul(cframes, (size_t)in_ch, &sz)) cache.reserve(sz);
        }
        if (tt::checked_mul((size_t)out_q, (size_t)mch, &sz)) tmp.reserve(sz);
    } else {
        if ((!e || !__atomic_load_n(&e->dsp_busy, __ATOMIC_ACQUIRE)) &&
            tt::checked_mul((size_t)in_q, (size_t)in_ch, &sz))
            in.reserve(sz);
        if (has_fx && tt::checked_mul((size_t)in_q, (size_t)mch, &sz)) { a.reserve(sz); b.reserve(sz); }
        if (kind == SUBMIX) {
            UINT32 tq = out_q > in_q ? out_q : in_q;
            if (tt::checked_mul((size_t)tq, (size_t)mch, &sz)) tmp.reserve(sz);
            if (orate != in_rate) {
                if (tt::checked_mul((size_t)in_q, (size_t)mch, &sz)) rs.fifo.reserve(sz);
                if (tt::checked_mul((size_t)out_q, (size_t)mch, &sz)) mix_buf.reserve(sz);
            }
        }
    }
}
} // namespace tt_xa2

#undef TT_XA2_CACHED_BUILTIN_
