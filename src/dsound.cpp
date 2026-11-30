/*
 * DirectSound (dsound.dll) on WASAPI.
 *
 * Every IDirectSound object opens one shared-mode WASAPI stream (32-bit float in the endpoint's
 * mix format, event driven, 20 ms buffer) and runs one mixer thread, like dsound does on Windows
 * since Vista: there is no hardware mixing, every buffer is software (DSBCAPS_LOCSOFTWARE).
 *
 * Mixer: each period the thread mixes every playing secondary buffer straight from its memory:
 * PCM 8/16/24/32-bit or float, mono, stereo or WAVEFORMATEXTENSIBLE layouts, converted to float,
 * resampled with 4-point Catmull-Rom interpolation from the buffer's frequency (times the 3D
 * Doppler factor) to the device rate (an exact copy when the rates match), effects applied, and
 * added into a preallocated mix buffer with per-channel gains computed from volume, pan and the
 * 3D model. The mix path takes no locks besides the device lock and never allocates.
 *
 * Cursors follow Windows: the write cursor is the mix position (everything before it has been
 * handed to the device and must not be rewritten); the play cursor trails it by what the device
 * still holds, converted back to buffer bytes. A stopped buffer reports play == write. Stop keeps
 * the position at the play cursor; a non-looping buffer that reaches its end stops and rewinds to
 * 0. Position notifications fire when the mix position passes their offset (so the data before
 * the offset is safe to overwrite); DSBPN_OFFSETSTOP fires on Stop and at the end of the buffer.
 *
 * 3D (IDirectSound3DBuffer/IDirectSound3DListener): inverse-distance rolloff between the minimum
 * and maximum distance (scaled by the rolloff factor; DSBCAPS_MUTE3DATMAXDISTANCE mutes beyond the
 * maximum), sound cones (gain interpolated in millibels between the inside and outside angles),
 * Doppler shift from the velocities along the source-listener line (distance and Doppler factors),
 * head-relative and disabled modes, and deferred settings applied by CommitDeferredSettings.
 * Direction is rendered by constant-power panning between the device's speakers.
 *
 * Effects (SetFX/GetObjectInPath): the nine standard DirectX effects (gargle, chorus, flanger,
 * echo, distortion, compressor, parametric EQ, Waves reverb and I3DL2 reverb) are builtin DSP with
 * their parameter interfaces and Windows' parameter ranges; they run on the buffer's signal after
 * rate conversion. They are DMOs as in dsdmo.dll (IMediaObject, IMediaObjectInPlace, IMediaParams,
 * IMediaParamInfo; COM classes under their GUIDs, not aggregatable here: Windows' are, for
 * DirectShow's DMO wrapper; parameter envelopes are not supported). Other effect GUIDs fail with REGDB_E_CLASSNOTREG/DSFXR_UNKNOWN: Windows would
 * create an application's own DMO registered under that CLSID, set the buffer's format as its input
 * and output type and run it on the buffer's data at the buffer's rate, before mixing (calling
 * Discontinuity on Play). That needs the effects moved ahead of rate conversion, into a processed
 * copy of the data in the buffer's format; not done. The standard effects attached to a buffer
 * report the buffer's format as their DMO types and take no other while attached.
 *
 * Capture (IDirectSoundCapture/IDirectSoundCaptureBuffer8): a WASAPI capture stream in the
 * buffer's own format feeds the circular capture buffer from a capture thread, with looping,
 * position notifications and DSBPN_OFFSETSTOP. Capture effects (AEC, noise suppression) are not
 * available (DSERR_FXUNAVAILABLE). Full duplex combines both.
 *
 * Buffers keep the device (not the IDirectSound object) alive: releasing the IDirectSound object
 * stops its output, and buffers an application still holds fail cleanly instead of crashing.
 * IKsPropertySet is answered honestly: no property sets (no EAX), as on Windows since Vista.
 */
#include "com.h"
#include "mmcss.h"
#include <math.h>
#include <mutex>
#include <string>
#include <vector>

/* Interfaces Titania calls on objects implemented elsewhere (WASAPI in src/audio.cpp) and the
 * interfaces it implements keep external linkage: CLAUDE.md, "Known gotchas". Layouts follow the
 * SDK's dsound.h, mmdeviceapi.h and audioclient.h. */
namespace tt_ds {
#pragma pack(push, 1)
struct WAVEFORMATEX { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE { WAVEFORMATEX Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX) == 18 && sizeof(WAVEFORMATEXTENSIBLE) == 40);
struct D3DVECTOR { float x, y, z; };
struct DSCAPS {
    DWORD dwSize, dwFlags, dwMinSecondarySampleRate, dwMaxSecondarySampleRate, dwPrimaryBuffers, dwMaxHwMixingAllBuffers,
        dwMaxHwMixingStaticBuffers, dwMaxHwMixingStreamingBuffers, dwFreeHwMixingAllBuffers, dwFreeHwMixingStaticBuffers,
        dwFreeHwMixingStreamingBuffers, dwMaxHw3DAllBuffers, dwMaxHw3DStaticBuffers, dwMaxHw3DStreamingBuffers, dwFreeHw3DAllBuffers,
        dwFreeHw3DStaticBuffers, dwFreeHw3DStreamingBuffers, dwTotalHwMemBytes, dwFreeHwMemBytes, dwMaxContigFreeHwMemBytes,
        dwUnlockTransferRateHwBuffers, dwPlayCpuOverheadSwBuffers, dwReserved1, dwReserved2;
};
static_assert(sizeof(DSCAPS) == 96);
struct DSBCAPS { DWORD dwSize, dwFlags, dwBufferBytes, dwUnlockTransferRate, dwPlayCpuOverhead; };
struct DSBUFFERDESC { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; GUID guid3DAlgorithm; };
struct DSBUFFERDESC1 { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; };
struct DSBPOSITIONNOTIFY { DWORD dwOffset; HANDLE hEventNotify; };
struct DSEFFECTDESC { DWORD dwSize, dwFlags; GUID guidDSFXClass; DWORD_PTR dwReserved1, dwReserved2; };
struct DS3DBUFFER {
    DWORD dwSize; D3DVECTOR vPosition, vVelocity; DWORD dwInsideConeAngle, dwOutsideConeAngle; D3DVECTOR vConeOrientation;
    LONG lConeOutsideVolume; float flMinDistance, flMaxDistance; DWORD dwMode;
};
struct DS3DLISTENER { DWORD dwSize; D3DVECTOR vPosition, vVelocity, vOrientFront, vOrientTop; float flDistanceFactor, flRolloffFactor, flDopplerFactor; };
static_assert(sizeof(DS3DBUFFER) == 64 && sizeof(DS3DLISTENER) == 64);
struct DSCCAPS { DWORD dwSize, dwFlags, dwFormats, dwChannels; };
struct DSCBCAPS { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; };
struct DSCEFFECTDESC { DWORD dwSize, dwFlags; GUID guidDSCFXClass, guidDSCFXInstance; DWORD dwReserved1, dwReserved2; };
struct DSCBUFFERDESC { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; DWORD dwFXCount; DSCEFFECTDESC *lpDSCFXDesc; };
struct DSCBUFFERDESC1 { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; };

/* effect parameters */
struct DSFXGargle { DWORD dwRateHz, dwWaveShape; };
struct DSFXChorus { float fWetDryMix, fDepth, fFeedback, fFrequency; LONG lWaveform; float fDelay; LONG lPhase; };
typedef DSFXChorus DSFXFlanger;
struct DSFXEcho { float fWetDryMix, fFeedback, fLeftDelay, fRightDelay; LONG lPanDelay; };
struct DSFXDistortion { float fGain, fEdge, fPostEQCenterFrequency, fPostEQBandwidth, fPreLowpassCutoff; };
struct DSFXCompressor { float fGain, fAttack, fRelease, fThreshold, fRatio, fPredelay; };
struct DSFXParamEq { float fCenter, fBandwidth, fGain; };
struct DSFXWavesReverb { float fInGain, fReverbMix, fReverbTime, fHighFreqRTRatio; };
struct DSFXI3DL2Reverb {
    LONG lRoom, lRoomHF; float flRoomRolloffFactor, flDecayTime, flDecayHFRatio; LONG lReflections; float flReflectionsDelay;
    LONG lReverb; float flReverbDelay, flDiffusion, flDensity, flHFReference;
};

struct IDirectSoundBuffer;
struct IDirectSound : tt::IUnknown {
    virtual HRESULT WINAPI CreateSoundBuffer(const DSBUFFERDESC *desc, IDirectSoundBuffer **out, tt::IUnknown *outer) = 0;
    virtual HRESULT WINAPI GetCaps(DSCAPS *caps) = 0;
    virtual HRESULT WINAPI DuplicateSoundBuffer(IDirectSoundBuffer *src, IDirectSoundBuffer **out) = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND hwnd, DWORD level) = 0;
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI GetSpeakerConfig(DWORD *config) = 0;
    virtual HRESULT WINAPI SetSpeakerConfig(DWORD config) = 0;
    virtual HRESULT WINAPI Initialize(const GUID *guid) = 0;
    virtual HRESULT WINAPI VerifyCertification(DWORD *certified) = 0;   /* IDirectSound8 */
};
struct IDirectSoundBuffer : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(DSBCAPS *caps) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(DWORD *play, DWORD *write) = 0;
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX *fmt, DWORD size, DWORD *written) = 0;
    virtual HRESULT WINAPI GetVolume(LONG *vol) = 0;
    virtual HRESULT WINAPI GetPan(LONG *pan) = 0;
    virtual HRESULT WINAPI GetFrequency(DWORD *freq) = 0;
    virtual HRESULT WINAPI GetStatus(DWORD *status) = 0;
    virtual HRESULT WINAPI Initialize(IDirectSound *ds, const DSBUFFERDESC *desc) = 0;
    virtual HRESULT WINAPI Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD flags) = 0;
    virtual HRESULT WINAPI Play(DWORD r1, DWORD prio, DWORD flags) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(DWORD pos) = 0;
    virtual HRESULT WINAPI SetFormat(const WAVEFORMATEX *fmt) = 0;
    virtual HRESULT WINAPI SetVolume(LONG vol) = 0;
    virtual HRESULT WINAPI SetPan(LONG pan) = 0;
    virtual HRESULT WINAPI SetFrequency(DWORD freq) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) = 0;
    virtual HRESULT WINAPI Restore() = 0;
    /* IDirectSoundBuffer8 */
    virtual HRESULT WINAPI SetFX(DWORD count, DSEFFECTDESC *desc, DWORD *results) = 0;
    virtual HRESULT WINAPI AcquireResources(DWORD flags, DWORD count, DWORD *results) = 0;
    virtual HRESULT WINAPI GetObjectInPath(const GUID &obj, DWORD index, const GUID &iid, void **out) = 0;
};
struct IDirectSoundNotify : tt::IUnknown {
    virtual HRESULT WINAPI SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos) = 0;
};
struct IDirectSound3DListener : tt::IUnknown {
    virtual HRESULT WINAPI GetAllParameters(DS3DLISTENER *l) = 0;
    virtual HRESULT WINAPI GetDistanceFactor(float *f) = 0;
    virtual HRESULT WINAPI GetDopplerFactor(float *f) = 0;
    virtual HRESULT WINAPI GetOrientation(D3DVECTOR *front, D3DVECTOR *top) = 0;
    virtual HRESULT WINAPI GetPosition(D3DVECTOR *p) = 0;
    virtual HRESULT WINAPI GetRolloffFactor(float *f) = 0;
    virtual HRESULT WINAPI GetVelocity(D3DVECTOR *v) = 0;
    virtual HRESULT WINAPI SetAllParameters(const DS3DLISTENER *l, DWORD apply) = 0;
    virtual HRESULT WINAPI SetDistanceFactor(float f, DWORD apply) = 0;
    virtual HRESULT WINAPI SetDopplerFactor(float f, DWORD apply) = 0;
    virtual HRESULT WINAPI SetOrientation(float xf, float yf, float zf, float xt, float yt, float zt, DWORD apply) = 0;
    virtual HRESULT WINAPI SetPosition(float x, float y, float z, DWORD apply) = 0;
    virtual HRESULT WINAPI SetRolloffFactor(float f, DWORD apply) = 0;
    virtual HRESULT WINAPI SetVelocity(float x, float y, float z, DWORD apply) = 0;
    virtual HRESULT WINAPI CommitDeferredSettings() = 0;
};
struct IDirectSound3DBuffer : tt::IUnknown {
    virtual HRESULT WINAPI GetAllParameters(DS3DBUFFER *b) = 0;
    virtual HRESULT WINAPI GetConeAngles(DWORD *inside, DWORD *outside) = 0;
    virtual HRESULT WINAPI GetConeOrientation(D3DVECTOR *o) = 0;
    virtual HRESULT WINAPI GetConeOutsideVolume(LONG *v) = 0;
    virtual HRESULT WINAPI GetMaxDistance(float *d) = 0;
    virtual HRESULT WINAPI GetMinDistance(float *d) = 0;
    virtual HRESULT WINAPI GetMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetPosition(D3DVECTOR *p) = 0;
    virtual HRESULT WINAPI GetVelocity(D3DVECTOR *v) = 0;
    virtual HRESULT WINAPI SetAllParameters(const DS3DBUFFER *b, DWORD apply) = 0;
    virtual HRESULT WINAPI SetConeAngles(DWORD inside, DWORD outside, DWORD apply) = 0;
    virtual HRESULT WINAPI SetConeOrientation(float x, float y, float z, DWORD apply) = 0;
    virtual HRESULT WINAPI SetConeOutsideVolume(LONG v, DWORD apply) = 0;
    virtual HRESULT WINAPI SetMaxDistance(float d, DWORD apply) = 0;
    virtual HRESULT WINAPI SetMinDistance(float d, DWORD apply) = 0;
    virtual HRESULT WINAPI SetMode(DWORD mode, DWORD apply) = 0;
    virtual HRESULT WINAPI SetPosition(float x, float y, float z, DWORD apply) = 0;
    virtual HRESULT WINAPI SetVelocity(float x, float y, float z, DWORD apply) = 0;
};
struct IKsPropertySet : tt::IUnknown {
    virtual HRESULT WINAPI Get(const GUID &set, ULONG id, void *inst, ULONG ninst, void *data, ULONG ndata, ULONG *ret) = 0;
    virtual HRESULT WINAPI Set(const GUID &set, ULONG id, void *inst, ULONG ninst, void *data, ULONG ndata) = 0;
    virtual HRESULT WINAPI QuerySupport(const GUID &set, ULONG id, ULONG *support) = 0;
};
struct IDirectSoundCaptureBuffer;
struct IDirectSoundCapture : tt::IUnknown {
    virtual HRESULT WINAPI CreateCaptureBuffer(const DSCBUFFERDESC *desc, IDirectSoundCaptureBuffer **out, tt::IUnknown *outer) = 0;
    virtual HRESULT WINAPI GetCaps(DSCCAPS *caps) = 0;
    virtual HRESULT WINAPI Initialize(const GUID *guid) = 0;
};
struct IDirectSoundCaptureBuffer : tt::IUnknown {
    virtual HRESULT WINAPI GetCaps(DSCBCAPS *caps) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(DWORD *capture, DWORD *read) = 0;
    virtual HRESULT WINAPI GetFormat(WAVEFORMATEX *fmt, DWORD size, DWORD *written) = 0;
    virtual HRESULT WINAPI GetStatus(DWORD *status) = 0;
    virtual HRESULT WINAPI Initialize(IDirectSoundCapture *dsc, const DSCBUFFERDESC *desc) = 0;
    virtual HRESULT WINAPI Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD flags) = 0;
    virtual HRESULT WINAPI Start(DWORD flags) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) = 0;
    /* IDirectSoundCaptureBuffer8 */
    virtual HRESULT WINAPI GetObjectInPath(const GUID &obj, DWORD index, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetFXStatus(DWORD count, DWORD *status) = 0;
};
struct IDirectSoundFullDuplex : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const GUID *capture, const GUID *render, const DSCBUFFERDESC *cdesc, const DSBUFFERDESC *rdesc,
                                      HWND hwnd, DWORD level, IDirectSoundCaptureBuffer **cbuf, IDirectSoundBuffer **rbuf) = 0;
};
/* effect parameter interfaces: SetAllParameters/GetAllParameters (I3DL2 adds presets and quality) */
template <class P> struct IDirectSoundFX : tt::IUnknown {
    virtual HRESULT WINAPI SetAllParameters(const P *p) = 0;
    virtual HRESULT WINAPI GetAllParameters(P *p) = 0;
};
struct IDirectSoundFXI3DL2Reverb : IDirectSoundFX<DSFXI3DL2Reverb> {
    virtual HRESULT WINAPI SetPreset(DWORD preset) = 0;
    virtual HRESULT WINAPI GetPreset(DWORD *preset) = 0;
    virtual HRESULT WINAPI SetQuality(LONG quality) = 0;
    virtual HRESULT WINAPI GetQuality(LONG *quality) = 0;
};

/* WASAPI slices (SDK vtable order) */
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
struct IAudioCaptureClient_ : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpcpos) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(UINT32 frames) = 0;
    virtual HRESULT WINAPI GetNextPacketSize(UINT32 *frames) = 0;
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
    virtual HRESULT WINAPI GetState(DWORD *state) = 0;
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
/* an application's buffer that the effect DMOs call (outside the anonymous namespace: see the
 * "pure virtual method called" gotcha in CLAUDE.md) */
struct IMediaBuffer : tt::IUnknown {
    virtual HRESULT WINAPI SetLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *max) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) = 0;
};
} // namespace tt_ds
using namespace tt_ds;

namespace {

/* ------------------------------------------------------------------ constants */

#define DS_OK_ S_OK
#define DS_NO_VIRTUALIZATION ((HRESULT)0x0878000A)
#define DSERR_ALLOCATED ((HRESULT)0x8878000A)
#define DSERR_CONTROLUNAVAIL ((HRESULT)0x8878001E)
#define DSERR_INVALIDPARAM E_INVALIDARG
#define DSERR_INVALIDCALL ((HRESULT)0x88780032)
#define DSERR_PRIOLEVELNEEDED ((HRESULT)0x88780046)
#define DSERR_BADFORMAT ((HRESULT)0x88780064)
#define DSERR_NODRIVER ((HRESULT)0x88780078)
#define DSERR_ALREADYINITIALIZED ((HRESULT)0x88780082)
#define DSERR_BUFFERLOST ((HRESULT)0x88780096)
#define DSERR_UNINITIALIZED ((HRESULT)0x887800AA)
#define DSERR_BUFFERTOOSMALL ((HRESULT)0x887800B4)
#define DSERR_DS8_REQUIRED ((HRESULT)0x887800BE)
#define DSERR_FXUNAVAILABLE ((HRESULT)0x887800DC)
#define DSERR_OBJECTNOTFOUND ((HRESULT)0x88781161)
#define DSERR_UNSUPPORTED E_NOTIMPL
#define DSERR_OUTOFMEMORY E_OUTOFMEMORY
#define DSERR_NOAGGREGATION CLASS_E_NOAGGREGATION
#define E_PROP_ID_UNSUPPORTED ((HRESULT)0x80070490)

enum : DWORD {
    DSSCL_NORMAL = 1, DSSCL_PRIORITY = 2, DSSCL_EXCLUSIVE = 3, DSSCL_WRITEPRIMARY = 4,
    DSBCAPS_PRIMARYBUFFER = 0x1, DSBCAPS_STATIC = 0x2, DSBCAPS_LOCHARDWARE = 0x4, DSBCAPS_LOCSOFTWARE = 0x8, DSBCAPS_CTRL3D = 0x10,
    DSBCAPS_CTRLFREQUENCY = 0x20, DSBCAPS_CTRLPAN = 0x40, DSBCAPS_CTRLVOLUME = 0x80, DSBCAPS_CTRLPOSITIONNOTIFY = 0x100,
    DSBCAPS_CTRLFX = 0x200, DSBCAPS_STICKYFOCUS = 0x4000, DSBCAPS_GLOBALFOCUS = 0x8000, DSBCAPS_GETCURRENTPOSITION2 = 0x10000,
    DSBCAPS_MUTE3DATMAXDISTANCE = 0x20000, DSBCAPS_LOCDEFER = 0x40000, DSBCAPS_TRUEPLAYPOSITION = 0x80000,
    DSBPLAY_LOOPING = 0x1, DSBPLAY_LOCHARDWARE = 0x2, DSBPLAY_LOCSOFTWARE = 0x4, DSBPLAY_TERMINATEBY_TIME = 0x8,
    DSBPLAY_TERMINATEBY_DISTANCE = 0x10, DSBPLAY_TERMINATEBY_PRIORITY = 0x20,
    DSBSTATUS_PLAYING = 0x1, DSBSTATUS_BUFFERLOST = 0x2, DSBSTATUS_LOOPING = 0x4, DSBSTATUS_LOCHARDWARE = 0x8, DSBSTATUS_LOCSOFTWARE = 0x10,
    DSBLOCK_FROMWRITECURSOR = 0x1, DSBLOCK_ENTIREBUFFER = 0x2,
    DSBSIZE_MIN = 4, DSBSIZE_MAX = 0x0FFFFFFF, DSBFREQUENCY_ORIGINAL = 0, DSBFREQUENCY_MIN = 100, DSBFREQUENCY_MAX = 200000,
    DSBPN_OFFSETSTOP = 0xFFFFFFFF,
    DSCAPS_PRIMARYMONO = 0x1, DSCAPS_PRIMARYSTEREO = 0x2, DSCAPS_PRIMARY8BIT = 0x4, DSCAPS_PRIMARY16BIT = 0x8, DSCAPS_CONTINUOUSRATE = 0x10,
    DSCAPS_EMULDRIVER = 0x20, DSCAPS_CERTIFIED = 0x40, DSCAPS_SECONDARYMONO = 0x100, DSCAPS_SECONDARYSTEREO = 0x200,
    DSCAPS_SECONDARY8BIT = 0x400, DSCAPS_SECONDARY16BIT = 0x800,
    DSSPEAKER_HEADPHONE = 1, DSSPEAKER_MONO = 2, DSSPEAKER_QUAD = 3, DSSPEAKER_STEREO = 4, DSSPEAKER_SURROUND = 5, DSSPEAKER_5POINT1 = 6,
    DSSPEAKER_7POINT1 = 7, DSSPEAKER_7POINT1_SURROUND = 8, DSSPEAKER_5POINT1_SURROUND = 9, DSSPEAKER_GEOMETRY_WIDE = 20,
    DS3D_IMMEDIATE = 0, DS3D_DEFERRED = 1, DS3DMODE_NORMAL = 0, DS3DMODE_HEADRELATIVE = 1, DS3DMODE_DISABLE = 2,
    DSCBCAPS_WAVEMAPPED = 0x80000000, DSCBCAPS_CTRLFX = 0x200, DSCCAPS_MULTIPLECAPTURE = 0x1, DSCBSTART_LOOPING = 1,
    DSCBSTATUS_CAPTURING = 1, DSCBSTATUS_LOOPING = 2, DSCBLOCK_ENTIREBUFFER = 1,
    DSFXR_PRESENT = 0, DSFXR_LOCHARDWARE = 1, DSFXR_LOCSOFTWARE = 2, DSFXR_UNALLOCATED = 3, DSFXR_FAILED = 4, DSFXR_UNKNOWN = 5,
};
constexpr LONG DSBVOLUME_MIN = -10000, DSBVOLUME_MAX = 0, DSBPAN_LEFT = -10000, DSBPAN_RIGHT = 10000;
constexpr float DS3D_DEFAULTMAXDISTANCE = 1e9f, SPEED_OF_SOUND = 343.3f;
constexpr unsigned MAX_CH = 8;

TT_GUID(IID_IDirectSound, 0x279AFA83, 0x4981, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectSound8, 0xC50A7E93, 0xF395, 0x4834, 0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66);
TT_GUID(IID_IDirectSoundBuffer, 0x279AFA85, 0x4981, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectSoundBuffer8, 0x6825A449, 0x7524, 0x4D82, 0x92, 0x0F, 0x50, 0xE3, 0x6A, 0xB3, 0xAB, 0x1E);
TT_GUID(IID_IDirectSoundNotify, 0xB0210783, 0x89CD, 0x11D0, 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16);
TT_GUID(IID_IDirectSound3DListener, 0x279AFA84, 0x4981, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectSound3DBuffer, 0x279AFA86, 0x4981, 0x11CE, 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60);
TT_GUID(IID_IDirectSoundCapture, 0xB0210781, 0x89CD, 0x11D0, 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16);
TT_GUID(IID_IDirectSoundCaptureBuffer, 0xB0210782, 0x89CD, 0x11D0, 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16);
TT_GUID(IID_IDirectSoundCaptureBuffer8, 0x00990DF4, 0x0DBB, 0x4872, 0x83, 0x3E, 0x6D, 0x30, 0x3E, 0x80, 0xAE, 0xB6);
TT_GUID(IID_IDirectSoundFullDuplex, 0xEDCB4C7A, 0xDAAB, 0x4216, 0xA4, 0x2E, 0x6C, 0x50, 0x59, 0x6D, 0xDC, 0x1D);
TT_GUID(IID_IKsPropertySet, 0x31EFAC30, 0x515C, 0x11D0, 0xA9, 0xAA, 0x00, 0xAA, 0x00, 0x61, 0xBE, 0x93);
TT_GUID(CLSID_DirectSound, 0x47D4D946, 0x62E8, 0x11CF, 0x93, 0xBC, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_DirectSound8, 0x3901CC3F, 0x84B5, 0x4FA4, 0xBA, 0x35, 0xAA, 0x81, 0x72, 0xB8, 0xA0, 0x9B);
TT_GUID(CLSID_DirectSoundCapture, 0xB0210780, 0x89CD, 0x11D0, 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16);
TT_GUID(CLSID_DirectSoundCapture8, 0xE4BCAC13, 0x7F99, 0x4908, 0x9A, 0x8E, 0x74, 0xE3, 0xBF, 0x24, 0xB6, 0xE1);
TT_GUID(CLSID_DirectSoundFullDuplex, 0xFEA4300C, 0x7959, 0x4147, 0xB2, 0x6A, 0x23, 0x77, 0xB9, 0xE7, 0xA9, 0x1D);
TT_GUID(DSDEVID_DefaultPlayback, 0xDEF00000, 0x9C6D, 0x47ED, 0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03);
TT_GUID(DSDEVID_DefaultCapture, 0xDEF00001, 0x9C6D, 0x47ED, 0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03);
TT_GUID(DSDEVID_DefaultVoicePlayback, 0xDEF00002, 0x9C6D, 0x47ED, 0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03);
TT_GUID(DSDEVID_DefaultVoiceCapture, 0xDEF00003, 0x9C6D, 0x47ED, 0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03);
TT_GUID(DS3DALG_NO_VIRTUALIZATION, 0xC241333F, 0x1C1B, 0x11D2, 0x94, 0xF5, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
TT_GUID(DS3DALG_HRTF_FULL, 0xC2413340, 0x1C1B, 0x11D2, 0x94, 0xF5, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
TT_GUID(DS3DALG_HRTF_LIGHT, 0xC2413342, 0x1C1B, 0x11D2, 0x94, 0xF5, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
TT_GUID(GUID_All_Objects, 0xAA114DE5, 0xC262, 0x4169, 0xA1, 0xC8, 0x23, 0xD6, 0x98, 0xCC, 0x73, 0xB5);
TT_GUID(GUID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
TT_GUID(KSDATAFORMAT_SUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(CLSID_MMDeviceEnumerator_, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
TT_GUID(IID_IMMDeviceEnumerator_, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
TT_GUID(IID_IAudioClient_, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
TT_GUID(IID_IAudioRenderClient_, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
TT_GUID(IID_IAudioCaptureClient_, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
TT_GUID(FMTID_Device_, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0);
TT_GUID(FMTID_AudioEndpoint_, 0x1DA5D803, 0xD492, 0x4EDD, 0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E);
const PROPERTYKEY PKEY_Device_FriendlyName_ = { FMTID_Device_, 14 };
const PROPERTYKEY PKEY_AudioEndpoint_GUID_ = { FMTID_AudioEndpoint_, 4 };

/* ------------------------------------------------------------------ kernel32 */

struct K32 {
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL (WINAPI *SetEvent)(HANDLE);
    BOOL (WINAPI *CloseHandle)(HANDLE);
    HANDLE (WINAPI *CreateThread)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    DWORD (WINAPI *WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD);
    DWORD (WINAPI *WaitForSingleObject)(HANDLE, DWORD);
    BOOL (WINAPI *SetThreadPriority)(HANDLE, int);
    int (WINAPI *WideCharToMultiByte)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    int (WINAPI *MultiByteToWideChar)(UINT, DWORD, const char *, int, WCHAR *, int);
    HRESULT (WINAPI *PropVariantClear)(PROPVARIANT *);
};
const K32 &k32()
{
    static K32 k;            /* filled once; concurrent first calls store the same values */
    static int ready;
    if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) {
#define K(dll, n) k.n = (decltype(k.n))tt_builtin_lookup(dll, #n)
        K("kernel32", CreateEventW); K("kernel32", SetEvent); K("kernel32", CloseHandle); K("kernel32", CreateThread);
        K("kernel32", WaitForMultipleObjects); K("kernel32", WaitForSingleObject); K("kernel32", SetThreadPriority);
        K("kernel32", WideCharToMultiByte); K("kernel32", MultiByteToWideChar); K("ole32", PropVariantClear);
#undef K
        __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    }
    return k;
}
HANDLE new_event() { return k32().CreateEventW(nullptr, FALSE, FALSE, nullptr); }
HANDLE start_thread(DWORD (WINAPI *fn)(void *), void *arg)
{
    HANDLE h = k32().CreateThread(nullptr, 0, fn, arg, 0, nullptr);
    if (h) k32().SetThreadPriority(h, 15 /* THREAD_PRIORITY_TIME_CRITICAL */);
    return h;
}

/* ------------------------------------------------------------------ endpoints */

bool parse_guid(const WCHAR *s, GUID *g)
{
    if (!s || s[0] != '{') return false;
    auto hex = [](WCHAR c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    static const int len[] = { 8, 4, 4, 4, 12 };
    uint64_t part[5];
    const WCHAR *p = s + 1;
    for (int i = 0; i < 5; i++) {
        part[i] = 0;
        for (int k = 0; k < len[i]; k++, p++) { int h = hex(*p); if (h < 0) return false; part[i] = part[i] << 4 | (unsigned)h; }
        if (*p++ != (i < 4 ? '-' : '}')) return false;
    }
    g->d1 = (DWORD)part[0]; g->d2 = (WORD)part[1]; g->d3 = (WORD)part[2];
    g->d4[0] = (BYTE)(part[3] >> 8); g->d4[1] = (BYTE)part[3];
    for (int i = 0; i < 6; i++) g->d4[2 + i] = (BYTE)(part[4] >> (40 - 8 * i));
    return true;
}

/* the endpoint's DirectSound GUID (PKEY_AudioEndpoint_GUID) and optionally its friendly name (CoTaskMemAlloc'd) */
bool endpoint_guid(IMMDevice_ *dev, GUID *g, WCHAR **name)
{
    IPropertyStore_ *ps = nullptr;
    if (dev->OpenPropertyStore(0 /* STGM_READ */, &ps) != S_OK) return false;
    PROPVARIANT v = {};
    bool ok = ps->GetValue(PKEY_AudioEndpoint_GUID_, &v) == S_OK && v.vt == VT_LPWSTR && parse_guid(v.pwszVal, g);
    k32().PropVariantClear(&v);
    if (ok && name) {
        PROPVARIANT n = {};
        *name = ps->GetValue(PKEY_Device_FriendlyName_, &n) == S_OK && n.vt == VT_LPWSTR ? tt_co_wcsdup(n.pwszVal) : nullptr;
        k32().PropVariantClear(&n);
    }
    ps->Release();
    return ok;
}

IMMDeviceEnumerator_ *enumerator()
{
    IMMDeviceEnumerator_ *en = nullptr;
    tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    return en;
}

/* a DirectSound device GUID (a DSDEVID_* alias, NULL or GUID_NULL for the default) -> the active endpoint */
HRESULT find_endpoint(int flow, const GUID *want, IMMDevice_ **out, GUID *resolved)
{
    *out = nullptr;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return DSERR_NODRIVER;
    HRESULT hr = DSERR_NODRIVER;
    int role = -1;
    if (!want || *want == GUID_NULL_ || *want == (flow ? DSDEVID_DefaultCapture : DSDEVID_DefaultPlayback)) role = 1 /* eMultimedia */;
    else if (*want == (flow ? DSDEVID_DefaultVoiceCapture : DSDEVID_DefaultVoicePlayback)) role = 2 /* eCommunications */;
    else if (*want == DSDEVID_DefaultPlayback || *want == DSDEVID_DefaultVoicePlayback || *want == DSDEVID_DefaultCapture ||
             *want == DSDEVID_DefaultVoiceCapture) { en->Release(); return DSERR_NODRIVER; }   /* the other direction's default */
    if (role >= 0) {
        IMMDevice_ *d = nullptr;
        if (en->GetDefaultAudioEndpoint(flow, role, &d) == S_OK) {
            GUID g;
            if (endpoint_guid(d, &g, nullptr)) { *out = d; if (resolved) *resolved = g; hr = DS_OK_; }
            else d->Release();
        }
        en->Release();
        return hr;
    }
    IMMDeviceCollection_ *c = nullptr;
    hr = DSERR_INVALIDPARAM;   /* a GUID that names no active endpoint */
    UINT n = 0;
    if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) == S_OK && c->GetCount(&n) == S_OK) {
        for (UINT i = 0; i < n && !*out; i++) {
            IMMDevice_ *d = nullptr;
            GUID g;
            if (c->Item(i, &d) != S_OK) continue;
            if (endpoint_guid(d, &g, nullptr) && g == *want) { *out = d; if (resolved) *resolved = g; hr = DS_OK_; }
            else d->Release();
        }
    }
    if (c) c->Release();
    en->Release();
    return hr;
}

/* ------------------------------------------------------------------ formats */

enum SampleKind { K_U8, K_S16, K_S24, K_S32, K_F32 };
struct Fmt {
    SampleKind kind = K_S16;
    unsigned ch = 2, bytes = 2, block = 4;
    DWORD rate = 44100, mask = 3;
};
DWORD default_mask(unsigned ch)
{
    static const DWORD m[] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3F, 0x13F, 0x63F };
    return ch < 9 ? m[ch] : 0;
}

/* WAVEFORMATEX checks shared by secondary buffers and the primary format (Windows' rules: the
 * block size must match, nAvgBytesPerSec is not checked against it) */
bool basic_format_ok(const WAVEFORMATEX *w)
{
    return w->wBitsPerSample >= 8 && w->wBitsPerSample % 8 == 0 && w->nChannels && w->nSamplesPerSec && w->nAvgBytesPerSec &&
           w->nBlockAlign == w->nChannels * w->wBitsPerSample / 8;
}

/* a secondary buffer's format -> mixer format; DS_OK or the error CreateSoundBuffer returns */
HRESULT parse_format(const WAVEFORMATEX *w, Fmt *f)
{
    WORD tag = w->wFormatTag;
    if (tag != 1 && tag != 3 && tag != 0xFFFE) return DSERR_BADFORMAT;
    if (!basic_format_ok(w)) return DSERR_INVALIDPARAM;
    if (w->nChannels > 2 && tag != 0xFFFE) return DSERR_INVALIDPARAM;
    f->mask = default_mask(w->nChannels);
    if (tag == 0xFFFE) {
        auto *x = (const WAVEFORMATEXTENSIBLE *)w;
        if (w->cbSize < 22) return DSERR_INVALIDPARAM;
        bool known = x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM_ || x->SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
        if (w->cbSize > 22 && !(known && w->cbSize == sizeof(WAVEFORMATEXTENSIBLE))) return DSERR_CONTROLUNAVAIL;
        if (!known) return DSERR_INVALIDPARAM;
        if (x->wValidBitsPerSample > w->wBitsPerSample) return DSERR_INVALIDPARAM;
        tag = x->SubFormat == KSDATAFORMAT_SUBTYPE_PCM_ ? 1 : 3;
        if ((unsigned)__builtin_popcount(x->dwChannelMask) == w->nChannels) f->mask = x->dwChannelMask;
    }
    if (w->nChannels > MAX_CH) return DSERR_INVALIDPARAM;
    if (tag == 3 && w->wBitsPerSample != 32) return DSERR_INVALIDPARAM;
    if (tag == 1 && w->wBitsPerSample > 32) return DSERR_INVALIDPARAM;
    f->ch = w->nChannels;
    f->bytes = w->wBitsPerSample / 8;
    f->block = w->nBlockAlign;
    f->rate = w->nSamplesPerSec;
    f->kind = tag == 3 ? K_F32 : f->bytes == 1 ? K_U8 : f->bytes == 2 ? K_S16 : f->bytes == 3 ? K_S24 : K_S32;
    return DS_OK_;
}

/* a copy of a WAVEFORMATEX(+cbSize) for GetFormat; EXTENSIBLE with 0 valid bits reads back filled in (Vista+) */
std::vector<BYTE> copy_format(const WAVEFORMATEX *w)
{
    size_t n = sizeof(WAVEFORMATEX) + (w->wFormatTag == 1 ? 0 : w->cbSize);
    std::vector<BYTE> v((const BYTE *)w, (const BYTE *)w + n);
    auto *c = (WAVEFORMATEX *)v.data();
    if (w->wFormatTag == 1) c->cbSize = 0;
    if (c->wFormatTag == 0xFFFE && n >= sizeof(WAVEFORMATEXTENSIBLE) && !((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample)
        ((WAVEFORMATEXTENSIBLE *)c)->wValidBitsPerSample = c->wBitsPerSample;
    return v;
}

HRESULT get_format(const std::vector<BYTE> &f, WAVEFORMATEX *out, DWORD size, DWORD *written)
{
    DWORD need = (DWORD)f.size();
    if (out) {
        if (size < need) { if (written) *written = 0; return DSERR_INVALIDPARAM; }
        memcpy(out, f.data(), need);
        if (written) *written = need;
        return DS_OK_;
    }
    if (!written) return DSERR_INVALIDPARAM;
    *written = need;
    return DS_OK_;
}

inline float fetch(const BYTE *p, SampleKind k)
{
    switch (k) {
    case K_U8: return ((int)p[0] - 128) * (1.0f / 128);
    case K_S16: { int16_t s; memcpy(&s, p, 2); return s * (1.0f / 32768); }
    case K_S24: return (float)(int32_t)((uint32_t)p[0] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 24) * (1.0f / 2147483648.0f);
    case K_S32: { int32_t s; memcpy(&s, p, 4); return (float)s * (1.0f / 2147483648.0f); }
    default: { float f; memcpy(&f, p, 4); return f; }
    }
}

/* millibels -> linear amplitude */
inline float mb_gain(double mb) { return mb <= DSBVOLUME_MIN ? 0.0f : (float)pow(10.0, mb / 2000.0); }

/* ------------------------------------------------------------------ effects (DSP side) */

/* the processing half of an effect object: runs in the mixer, in place on interleaved floats */
struct DmoState;
struct FxCore {
    pthread_mutex_t *lock = nullptr;   /* the device lock while attached to a buffer (parameter changes take it) */
    DmoState *dmo = nullptr;           /* the effect's DMO side (effects-as-DMOs below) */
    unsigned rate = 48000, ch = 2;
    virtual void configure(unsigned r, unsigned c) = 0;   /* sizes the state; never called from the mix path */
    virtual void process(float *buf, UINT32 frames) = 0;
    virtual ~FxCore() {}
};
/* a buffer's effect: its DMO types become the buffer's format (wfx), and stay while attached */
void dmo_attach(DmoState *d, const BYTE *wfx, size_t n);
void dmo_detach(DmoState *d);
/* the standard effects: a COM object answering IUnknown and its parameter interface */
HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core);

/* ------------------------------------------------------------------ device and buffers */

struct Shared {   /* sound data shared by a buffer and its duplicates */
    LONG refs = 1;
    BYTE *mem = nullptr;
    DWORD len = 0;
    LONG locked = 0;   /* bytes locked and not yet unlocked */
    std::vector<std::pair<DWORD, DWORD>> regions;   /* locked pieces (offset, bytes): Lock/Unlock track them like Windows */
    ~Shared() { free(mem); }
};
struct FxSlot { GUID clsid; tt::IUnknown *obj; FxCore *core; };
struct Listener { DS3DLISTENER cur, pend; bool dirty = false; };
class Buffer;
class CaptureBuffer;

const DS3DLISTENER default_listener = { sizeof(DS3DLISTENER), { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 1 }, { 0, 1, 0 }, 1.0f, 1.0f, 1.0f };
const DS3DBUFFER default_3d = { sizeof(DS3DBUFFER), { 0, 0, 0 }, { 0, 0, 0 }, 360, 360, { 0, 0, 1 }, 0, 1.0f, DS3D_DEFAULTMAXDISTANCE, DS3DMODE_NORMAL };

struct Device {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool ds8 = false, dead = false;
    GUID guid = {};
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    HANDLE event = nullptr, quit = nullptr, thread = nullptr;
    UINT32 bufsize = 0, rate = 48000, ch = 2;
    DWORD mask = 3;
    std::vector<Buffer *> buffers;   /* secondary buffers */
    Buffer *primary = nullptr;
    DWORD level = DSSCL_NORMAL;
    std::vector<BYTE> primary_fmt;
    LONG master_vol = 0, master_pan = 0;
    float master[MAX_CH];
    Listener lis;
    /* speakers for 3D panning (LFE excluded), sorted by azimuth */
    unsigned nspk = 0;
    int spk_ch[MAX_CH], fl = -1, fr = -1;
    float spk_az[MAX_CH];
    std::vector<float> mix, tmp;     /* bufsize * channels, allocated at open */
    HANDLE pend[64];                 /* notification events to signal after the lock is dropped */
    unsigned npend = 0;
    UINT64 mixed = 0;                /* device frames mixed */

    Device() { for (float &m : master) m = 1.0f; lis.cur = lis.pend = default_listener; }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release();
    HRESULT open(IMMDevice_ *dev);
    void shutdown();
    void mix_locked(float *out, UINT32 frames);
    void queue_event(HANDLE h)
    {
        if (!h) return;
        if (npend < sizeof pend / sizeof *pend) pend[npend++] = h;
        else k32().SetEvent(h);
    }
    void flush_events()   /* lock held by the caller: copies, then signals unlocked */
    {
        HANDLE hs[sizeof pend / sizeof *pend];
        unsigned n = npend;
        memcpy(hs, pend, n * sizeof *hs);
        npend = 0;
        pthread_mutex_unlock(&lock);
        for (unsigned i = 0; i < n; i++) k32().SetEvent(hs[i]);
        pthread_mutex_lock(&lock);
    }
    void recalc_master()
    {
        float g = mb_gain(master_vol);
        for (unsigned c = 0; c < MAX_CH; c++) master[c] = g;
        if (fl >= 0 && fr >= 0) {
            if (master_pan > 0) master[fl] = mb_gain(master_vol - master_pan);
            if (master_pan < 0) master[fr] = mb_gain(master_vol + master_pan);
        }
    }
    void recalc_3d_all();
    DWORD speaker_config() const
    {
        switch (ch) {
        case 1: return DSSPEAKER_MONO;
        case 4: return DSSPEAKER_QUAD;
        case 6: return mask == 0x60F ? DSSPEAKER_5POINT1_SURROUND : DSSPEAKER_5POINT1;
        case 8: return mask == 0x63F ? DSSPEAKER_7POINT1_SURROUND : DSSPEAKER_7POINT1;
        default: return DSSPEAKER_STEREO | DSSPEAKER_GEOMETRY_WIDE << 16;
        }
    }
};

/* 3D vector helpers */
struct V3 { float x, y, z; };
inline V3 v3(const D3DVECTOR &v) { return { v.x, v.y, v.z }; }
inline V3 operator-(V3 a, V3 b) { return { a.x - b.x, a.y - b.y, a.z - b.z }; }
inline V3 operator*(V3 a, float s) { return { a.x * s, a.y * s, a.z * s }; }
inline float dot(V3 a, V3 b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
inline V3 cross(V3 a, V3 b) { return { a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x }; }
inline float len(V3 a) { return sqrtf(dot(a, a)); }
inline V3 norm(V3 a) { float l = len(a); return l > 1e-12f ? a * (1.0f / l) : V3{ 0, 0, 0 }; }

/* constant-power panning of a direction (azimuth in radians, 0 ahead, positive to the right)
 * over the device's speakers; out[] gets per-channel gains */
void pan_direction(const Device *d, float az, float gain, float *out)
{
    for (unsigned c = 0; c < MAX_CH; c++) out[c] = 0.0f;
    if (d->nspk == 0) return;
    if (d->nspk == 1) { out[d->spk_ch[0]] = gain; return; }
    if (d->nspk == 2 && d->fl >= 0 && d->fr >= 0) {   /* stereo: left/right balance from the lateral component */
        float p = sinf(az);
        out[d->fl] = gain * sqrtf((1.0f - p) * 0.5f);
        out[d->fr] = gain * sqrtf((1.0f + p) * 0.5f);
        return;
    }
    const float two_pi = 6.28318530718f;
    while (az < d->spk_az[0]) az += two_pi;
    while (az >= d->spk_az[0] + two_pi) az -= two_pi;
    unsigned i = 0;
    while (i + 1 < d->nspk && az >= d->spk_az[i + 1]) i++;
    unsigned j = (i + 1) % d->nspk;
    float a0 = d->spk_az[i], a1 = j ? d->spk_az[j] : d->spk_az[0] + two_pi;
    float t = a1 > a0 ? (az - a0) / (a1 - a0) : 0.0f;
    out[d->spk_ch[i]] += gain * sqrtf(1.0f - t);
    out[d->spk_ch[j]] += gain * sqrtf(t);
}

/* channel matrix for a 2D buffer: each source channel to its speaker (missing speakers folded to
 * the front pair), pan attenuating the opposite side in millibels as Windows does */
void matrix_2d(const Device *d, const Fmt &f, LONG vol, LONG pan, float m[MAX_CH][MAX_CH])
{
    for (unsigned o = 0; o < MAX_CH; o++) for (unsigned s = 0; s < MAX_CH; s++) m[o][s] = 0.0f;
    float g = mb_gain(vol), gl = mb_gain(vol - (pan > 0 ? pan : 0)), gr = mb_gain(vol + (pan < 0 ? pan : 0));
    unsigned dch = d->ch;
    if (dch == 1) { for (unsigned s = 0; s < f.ch; s++) m[0][s] = (f.ch == 1 ? g : (gl + gr) * 0.5f) / (f.ch > 2 ? f.ch / 2.0f : 1.0f); return; }
    int L = d->fl >= 0 ? d->fl : 0, R = d->fr >= 0 ? d->fr : 1;
    if (f.ch == 1) { m[L][0] = gl; m[R][0] = gr; return; }
    auto pos = [](DWORD mask, DWORD bit) -> int { return mask & bit ? __builtin_popcount(mask & (bit - 1)) : -1; };
    const float h = 0.70710678f;
    for (unsigned s = 0; s < f.ch; s++) {
        DWORD bit = 0;
        for (DWORD b = 1, k = 0; b; b <<= 1) if (f.mask & b) { if (k == s) { bit = b; break; } k++; }
        bool left = bit & (0x1 | 0x10 | 0x40 | 0x200 | 0x800 | 0x1000 | 0x8000), right = bit & (0x2 | 0x20 | 0x80 | 0x400 | 0x4000 | 0x20000);
        float sg = left ? gl : right ? gr : g;
        int o = pos(d->mask, bit);
        if (!bit && f.ch == 2) o = s ? R : L;             /* no mask: plain stereo order */
        if (o >= 0 && (unsigned)o < dch) { m[o][s] = sg; continue; }
        if (bit == 0x8) continue;                          /* LFE without a subwoofer: dropped */
        if (left) m[L][s] = sg * h;
        else if (right) m[R][s] = sg * h;
        else { m[L][s] = gl * h; m[R][s] = gr * h; }      /* centre channels */
    }
}

HRESULT Device::open(IMMDevice_ *dev)
{
    if (dev->Activate(IID_IAudioClient_, 1 /* CLSCTX_INPROC_SERVER */, nullptr, (void **)&client) != S_OK) return DSERR_NODRIVER;
    WAVEFORMATEX *mf = nullptr;
    client->GetMixFormat(&mf);
    ch = mf && mf->nChannels ? mf->nChannels : 2;
    rate = mf && mf->nSamplesPerSec ? mf->nSamplesPerSec : 48000;
    mask = mf && mf->wFormatTag == 0xFFFE ? ((WAVEFORMATEXTENSIBLE *)mf)->dwChannelMask : 0;
    tt_heap_free(mf);
    if (ch > MAX_CH) ch = MAX_CH;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = default_mask(ch);
    WAVEFORMATEXTENSIBLE f = {};
    f.Format.wFormatTag = 0xFFFE; f.Format.nChannels = (WORD)ch; f.Format.nSamplesPerSec = rate; f.Format.wBitsPerSample = 32;
    f.Format.nBlockAlign = (WORD)(4 * ch); f.Format.nAvgBytesPerSec = rate * 4 * ch; f.Format.cbSize = 22;
    f.wValidBitsPerSample = 32; f.dwChannelMask = mask; f.SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    event = new_event();
    quit = new_event();
    HRESULT hr = client->Initialize(0 /* shared */, 0x40000 /* EVENTCALLBACK */, 200000 /* 20 ms */, 0, &f.Format, nullptr);
    if (hr == S_OK) hr = client->SetEventHandle(event);
    if (hr == S_OK) hr = client->GetBufferSize(&bufsize);
    if (hr == S_OK) hr = client->GetService(IID_IAudioRenderClient_, (void **)&render);
    if (hr != S_OK) { tt_log("dsound: cannot open the WASAPI stream (0x%08x)\n", (unsigned)hr); return DSERR_NODRIVER; }
    mix.assign((size_t)bufsize * ch, 0.0f);
    tmp.assign((size_t)bufsize * MAX_CH, 0.0f);
    /* speaker layout */
    static const struct { DWORD bit; float deg; } spk[] = {
        { 0x1, -30 }, { 0x2, 30 }, { 0x4, 0 }, { 0x10, -110 }, { 0x20, 110 }, { 0x40, -15 }, { 0x80, 15 }, { 0x100, 180 },
        { 0x200, -90 }, { 0x400, 90 },
    };
    nspk = 0;
    for (unsigned c = 0, k = 0; c < 32 && k < ch; c++) {
        DWORD bit = 1u << c;
        if (!(mask & bit)) continue;
        if (bit == 0x1) fl = (int)k;
        if (bit == 0x2) fr = (int)k;
        for (auto &s : spk) if (s.bit == bit) { spk_ch[nspk] = (int)k; spk_az[nspk] = s.deg * 3.14159265f / 180.0f; nspk++; }
        k++;
    }
    if (!nspk) { spk_ch[0] = 0; spk_az[0] = 0; nspk = 1; }
    for (unsigned i = 1; i < nspk; i++)   /* sort by azimuth */
        for (unsigned j = i; j > 0 && spk_az[j - 1] > spk_az[j]; j--) { std::swap(spk_az[j - 1], spk_az[j]); std::swap(spk_ch[j - 1], spk_ch[j]); }
    buffers.reserve(64);
    client->Start();
    addref();   /* the mixer thread's reference, dropped in shutdown() */
    thread = start_thread([](void *p) WINAPI -> DWORD {
        Device *d = (Device *)p;
        tt_mmcss_scope mmcss("Audio");
        HANDLE hs[2] = { d->quit, d->event };
        for (;;) {
            if (k32().WaitForMultipleObjects(2, hs, FALSE, 100) == 0) break;
            pthread_mutex_lock(&d->lock);
            UINT32 pad = 0;
            if (!d->dead && d->client->GetCurrentPadding(&pad) == S_OK && pad < d->bufsize) {
                UINT32 n = d->bufsize - pad;
                BYTE *out = nullptr;
                if (d->render->GetBuffer(n, &out) == S_OK) {
                    d->mix_locked((float *)out, n);
                    d->render->ReleaseBuffer(n, 0);
                }
            }
            if (d->npend) d->flush_events();
            pthread_mutex_unlock(&d->lock);
        }
        return 0;
    }, this);
    return thread ? DS_OK_ : DSERR_NODRIVER;
}

void Device::shutdown()
{
    if (thread) {
        k32().SetEvent(quit);
        k32().WaitForSingleObject(thread, INFINITE);
        k32().CloseHandle(thread);
        thread = nullptr;
        release();   /* the thread's reference */
    }
    pthread_mutex_lock(&lock);
    dead = true;
    if (client) client->Stop();
    pthread_mutex_unlock(&lock);
}

/* ------------------------------------------------------------------ buffers */

/* reference counting with one count per interface, like dsound: the object lives while any
 * interface has references (tear-offs are members of the object) */
template <class I, class Owner> class TearOff : public I {
protected:
    Owner *o_;
    LONG ref_ = 0;
public:
    explicit TearOff(Owner *o) : o_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) o_->iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) o_->iface_down();
        return (ULONG)r;
    }
};

class Buffer;
class Notify final : public TearOff<IDirectSoundNotify, Buffer> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos) override;
};
class Buffer3D final : public TearOff<IDirectSound3DBuffer, Buffer> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetAllParameters(DS3DBUFFER *b) override;
    HRESULT WINAPI GetConeAngles(DWORD *inside, DWORD *outside) override;
    HRESULT WINAPI GetConeOrientation(D3DVECTOR *o) override;
    HRESULT WINAPI GetConeOutsideVolume(LONG *v) override;
    HRESULT WINAPI GetMaxDistance(float *d) override;
    HRESULT WINAPI GetMinDistance(float *d) override;
    HRESULT WINAPI GetMode(DWORD *mode) override;
    HRESULT WINAPI GetPosition(D3DVECTOR *p) override;
    HRESULT WINAPI GetVelocity(D3DVECTOR *v) override;
    HRESULT WINAPI SetAllParameters(const DS3DBUFFER *b, DWORD apply) override;
    HRESULT WINAPI SetConeAngles(DWORD inside, DWORD outside, DWORD apply) override;
    HRESULT WINAPI SetConeOrientation(float x, float y, float z, DWORD apply) override;
    HRESULT WINAPI SetConeOutsideVolume(LONG v, DWORD apply) override;
    HRESULT WINAPI SetMaxDistance(float d, DWORD apply) override;
    HRESULT WINAPI SetMinDistance(float d, DWORD apply) override;
    HRESULT WINAPI SetMode(DWORD mode, DWORD apply) override;
    HRESULT WINAPI SetPosition(float x, float y, float z, DWORD apply) override;
    HRESULT WINAPI SetVelocity(float x, float y, float z, DWORD apply) override;
private:
    template <class F> HRESULT set(DWORD apply, F f);
};
class Listener3D final : public TearOff<IDirectSound3DListener, Buffer> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetAllParameters(DS3DLISTENER *l) override;
    HRESULT WINAPI GetDistanceFactor(float *f) override;
    HRESULT WINAPI GetDopplerFactor(float *f) override;
    HRESULT WINAPI GetOrientation(D3DVECTOR *front, D3DVECTOR *top) override;
    HRESULT WINAPI GetPosition(D3DVECTOR *p) override;
    HRESULT WINAPI GetRolloffFactor(float *f) override;
    HRESULT WINAPI GetVelocity(D3DVECTOR *v) override;
    HRESULT WINAPI SetAllParameters(const DS3DLISTENER *l, DWORD apply) override;
    HRESULT WINAPI SetDistanceFactor(float f, DWORD apply) override;
    HRESULT WINAPI SetDopplerFactor(float f, DWORD apply) override;
    HRESULT WINAPI SetOrientation(float xf, float yf, float zf, float xt, float yt, float zt, DWORD apply) override;
    HRESULT WINAPI SetPosition(float x, float y, float z, DWORD apply) override;
    HRESULT WINAPI SetRolloffFactor(float f, DWORD apply) override;
    HRESULT WINAPI SetVelocity(float x, float y, float z, DWORD apply) override;
    HRESULT WINAPI CommitDeferredSettings() override;
private:
    template <class F> HRESULT set(DWORD apply, F f);
};
template <class Owner> class KsProps final : public TearOff<IKsPropertySet, Owner> {
public:
    using TearOff<IKsPropertySet, Owner>::TearOff;
    /* no property sets (EAX and the like) are supported, as on Windows since Vista */
    HRESULT WINAPI Get(const GUID &, ULONG, void *, ULONG, void *, ULONG, ULONG *ret) override { if (ret) *ret = 0; return E_PROP_ID_UNSUPPORTED; }
    HRESULT WINAPI Set(const GUID &, ULONG, void *, ULONG, void *, ULONG) override { return E_PROP_ID_UNSUPPORTED; }
    HRESULT WINAPI QuerySupport(const GUID &, ULONG, ULONG *support) override { if (support) *support = 0; return E_PROP_ID_UNSUPPORTED; }
};

constexpr uint64_t ONE = 1ull << 32;

class Buffer final : public IDirectSoundBuffer {
public:
    LONG ref_ = 1, ifaces_ = 1;
    Device *dev;
    bool primary, lost = false;
    Shared *data = nullptr;
    DWORD flags = 0;
    std::vector<BYTE> wfx;
    Fmt fmt;
    DWORD freq = 0;
    LONG vol = 0, pan = 0;
    bool playing = false, looping = false;
    bool acquired = false;   /* DSBCAPS_LOCDEFER: resources taken by AcquireResources or Play (kept until release) */
    uint64_t pos = 0, step = ONE;   /* mix position and per-device-frame advance, 32.32 source frames */
    UINT32 dev_mixed = 0;           /* device frames mixed since Play/SetCurrentPosition (caps the play cursor's lag) */
    float mat[MAX_CH][MAX_CH];      /* [device channel][source channel] */
    float doppler = 1.0f;
    DS3DBUFFER cur3d = default_3d, pend3d = default_3d;
    bool dirty3d = false;
    std::vector<DSBPOSITIONNOTIFY> notifies;   /* sorted, DSBPN_OFFSETSTOP first */
    std::vector<FxSlot> fx;
    Notify notify_if{ this };
    Buffer3D b3d_if{ this };
    Listener3D lis_if{ this };
    KsProps<Buffer> ks_if{ this };

    Buffer(Device *d, bool prim) : dev(d), primary(prim) { d->addref(); memset(mat, 0, sizeof mat); }
    ~Buffer()
    {
        for (FxSlot &s : fx) { s.core->lock = nullptr; if (s.core->dmo) dmo_detach(s.core->dmo); s.obj->Release(); }
        if (data && !__atomic_sub_fetch(&data->refs, 1, __ATOMIC_ACQ_REL)) delete data;
        dev->release();
    }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down();

    DWORD nframes() const { return data ? data->len / fmt.block : 0; }
    bool is3d() const { return (flags & DSBCAPS_CTRL3D) && cur3d.dwMode != DS3DMODE_DISABLE; }
    void recalc();                       /* device lock held */
    DWORD play_cursor_locked();
    void stop_locked(bool to_play_cursor);
    void mix(float *acc, UINT32 frames);
    HRESULT alloc_primary(const Fmt &nf)   /* the primary buffer's memory: 100 ms of its format, silent */
    {
        /* its size stays what it was first, whatever SetFormat sets later (Windows; Wine's ds3d.c) */
        DWORD n = data && data->len ? data->len : nf.rate / 10 * nf.block;
        BYTE *mem = (BYTE *)calloc(1, n ? n : nf.block);
        if (!mem) return DSERR_OUTOFMEMORY;
        if (nf.kind == K_U8) memset(mem, 0x80, n);
        if (!data) data = new Shared();
        free(data->mem);
        data->mem = mem; data->len = n ? n : nf.block;
        fmt = nf;
        pos = 0;
        return DS_OK_;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;   /* the primary buffer's count stops at 0 (it belongs to the device) */
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) iface_down();
        return (ULONG)r;
    }
    HRESULT WINAPI GetCaps(DSBCAPS *caps) override;
    HRESULT WINAPI GetCurrentPosition(DWORD *play, DWORD *write) override;
    HRESULT WINAPI GetFormat(WAVEFORMATEX *f, DWORD size, DWORD *written) override;
    HRESULT WINAPI GetVolume(LONG *v) override;
    HRESULT WINAPI GetPan(LONG *p) override;
    HRESULT WINAPI GetFrequency(DWORD *f) override;
    HRESULT WINAPI GetStatus(DWORD *s) override;
    HRESULT WINAPI Initialize(IDirectSound *, const DSBUFFERDESC *) override { return DSERR_ALREADYINITIALIZED; }
    HRESULT WINAPI Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD flags) override;
    HRESULT WINAPI Play(DWORD r1, DWORD prio, DWORD flags) override;
    HRESULT WINAPI SetCurrentPosition(DWORD pos) override;
    HRESULT WINAPI SetFormat(const WAVEFORMATEX *f) override;
    HRESULT WINAPI SetVolume(LONG v) override;
    HRESULT WINAPI SetPan(LONG p) override;
    HRESULT WINAPI SetFrequency(DWORD f) override;
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) override;
    HRESULT WINAPI Restore() override;
    HRESULT WINAPI SetFX(DWORD count, DSEFFECTDESC *desc, DWORD *results) override;
    HRESULT WINAPI AcquireResources(DWORD flags, DWORD count, DWORD *results) override;
    HRESULT WINAPI GetObjectInPath(const GUID &obj, DWORD index, const GUID &iid, void **out) override;
};

void Device::release()
{
    if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) return;
    if (render) render->Release();
    if (client) client->Release();
    if (event) k32().CloseHandle(event);
    if (quit) k32().CloseHandle(quit);
    delete this;
}

void Buffer::iface_down()
{
    if (__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) return;
    if (primary) return;   /* lives as long as the device object */
    Device *d = dev;
    pthread_mutex_lock(&d->lock);
    for (size_t i = 0; i < d->buffers.size(); i++) if (d->buffers[i] == this) { d->buffers.erase(d->buffers.begin() + i); break; }
    pthread_mutex_unlock(&d->lock);
    delete this;
}

/* volume, pan, frequency and the 3D model -> step and channel matrix (device lock held) */
void Buffer::recalc()
{
    double f = (double)(primary ? fmt.rate : freq);
    float m3[MAX_CH];
    if (!primary && is3d()) {
        const DS3DLISTENER &L = dev->lis.cur;
        const DS3DBUFFER &B = cur3d;
        bool headrel = B.dwMode == DS3DMODE_HEADRELATIVE;
        V3 rel = headrel ? v3(B.vPosition) : v3(B.vPosition) - v3(L.vPosition);
        float dist = len(rel);
        double mb = vol;
        bool mute = false;
        if (!(dist <= 3.0e38f)) { mute = true; rel = V3{ 0, 0, 1 }; dist = 0; }   /* a NaN/infinite position (allowed) is silent */
        float mind = B.flMinDistance > 1e-9f ? B.flMinDistance : 1e-9f, d = dist;
        if (d > B.flMaxDistance) { if (flags & DSBCAPS_MUTE3DATMAXDISTANCE) mute = true; d = B.flMaxDistance; }
        if (d > mind) mb += 2000.0 * log10(mind / (mind + L.flRolloffFactor * (d - mind)));
        if ((B.dwInsideConeAngle != 360 || B.dwOutsideConeAngle != 360) && dist > 0) {
            V3 cone = norm(v3(B.vConeOrientation));
            if (len(cone) > 0) {
                float c = dot(cone, norm(rel * -1.0f));
                float ang = acosf(c > 1 ? 1 : c < -1 ? -1 : c) * 180.0f / 3.14159265f;
                float in = B.dwInsideConeAngle * 0.5f, out = B.dwOutsideConeAngle * 0.5f;
                if (ang >= out) mb += B.lConeOutsideVolume;
                else if (ang > in && out > in) mb += B.lConeOutsideVolume * (ang - in) / (out - in);
            }
        }
        /* direction in the listener's frame (left-handed: x right, y up, z ahead) */
        float x, z;
        if (headrel) { x = rel.x; z = rel.z; }
        else {
            V3 front = norm(v3(L.vOrientFront)), top = v3(L.vOrientTop);
            top = norm(top - front * dot(top, front));
            V3 right = cross(top, front);
            x = dot(rel, right); z = dot(rel, front);
        }
        float az = (x == 0 && z == 0) ? 0.0f : atan2f(x, z);
        pan_direction(dev, az, mute ? 0.0f : mb_gain(mb), m3);
        doppler = 1.0f;
        if (dist > 0 && L.flDopplerFactor > 0) {
            V3 u = rel * (1.0f / dist);
            float k = L.flDistanceFactor * L.flDopplerFactor, c = SPEED_OF_SOUND;
            float vs = dot(v3(B.vVelocity), u) * k, vl = headrel ? 0.0f : dot(v3(L.vVelocity), u) * k;
            vs = vs > c * 0.5f ? c * 0.5f : vs < -c * 0.5f ? -c * 0.5f : vs;
            vl = vl > c * 0.5f ? c * 0.5f : vl < -c * 0.5f ? -c * 0.5f : vl;
            doppler = (c + vl) / (c + vs);
        }
        f *= doppler;
        for (unsigned o = 0; o < MAX_CH; o++) for (unsigned s = 0; s < MAX_CH; s++) mat[o][s] = s < fmt.ch ? m3[o] / fmt.ch : 0.0f;
    } else {
        doppler = 1.0f;
        matrix_2d(dev, fmt, primary ? 0 : vol, primary ? 0 : pan, mat);
    }
    if (f < (double)DSBFREQUENCY_MIN) f = DSBFREQUENCY_MIN;
    if (f > (double)DSBFREQUENCY_MAX) f = DSBFREQUENCY_MAX;
    step = (uint64_t)(f / dev->rate * (double)ONE + 0.5);
    if (!step) step = 1;
}

void Device::recalc_3d_all()
{
    for (Buffer *b : buffers) if (b->flags & DSBCAPS_CTRL3D) b->recalc();
}

DWORD Buffer::play_cursor_locked()
{
    if (!playing) return (DWORD)(pos >> 32);
    UINT32 pad = 0;
    if (dev->client && !dev->dead) dev->client->GetCurrentPadding(&pad);
    UINT32 lag = pad < dev_mixed ? pad : dev_mixed;
    uint64_t back = (uint64_t)lag * step, n = (uint64_t)nframes() << 32;
    uint64_t p = pos;
    if (back <= p) p -= back;
    else if (looping && n) { back %= n; p = p + n - back; if (p >= n) p -= n; }
    else p = 0;
    return (DWORD)(p >> 32);
}

/* DSBPN_OFFSETSTOP notifications (they sort first) */
void fire_stop(Device *d, const std::vector<DSBPOSITIONNOTIFY> &n)
{
    for (const DSBPOSITIONNOTIFY &x : n) { if (x.dwOffset != DSBPN_OFFSETSTOP) break; d->queue_event(x.hEventNotify); }
}

/* notifications with offsets in [from, from + count) bytes, wrapping at len */
void fire_range(Device *d, const std::vector<DSBPOSITIONNOTIFY> &n, DWORD from, uint64_t count, DWORD len)
{
    if (!count || n.empty()) return;
    for (const DSBPOSITIONNOTIFY &x : n) {
        if (x.dwOffset == DSBPN_OFFSETSTOP) continue;
        uint64_t off = x.dwOffset >= from ? x.dwOffset - from : (uint64_t)x.dwOffset + len - from;
        if (count >= len || off < count) d->queue_event(x.hEventNotify);
    }
}

void Buffer::stop_locked(bool to_play_cursor)
{
    if (!playing) return;
    if (to_play_cursor) pos = (uint64_t)play_cursor_locked() << 32;
    playing = false;
    fire_stop(dev, notifies);
}

/* resamples this buffer into dev->tmp (source channels), runs its effects and adds it to acc */
void Buffer::mix(float *acc, UINT32 frames)
{
    const uint64_t n = nframes();
    if (!n) { playing = false; return; }
    const unsigned ch = fmt.ch, block = fmt.block, bytes = fmt.bytes;
    const SampleKind kind = fmt.kind;
    const BYTE *mem = data->mem;
    float *t = dev->tmp.data();
    const uint64_t start = pos, endfp = n << 32;
    uint64_t p = pos, unwrapped = pos;
    UINT32 produced = 0;
    bool ended = false;
    auto frame_ptr = [&](int64_t j) -> const BYTE * {   /* nullptr: silence (outside a one-shot buffer) */
        if (j >= 0 && (uint64_t)j < n) return mem + (size_t)j * block;
        if (!looping) return nullptr;
        j %= (int64_t)n;
        if (j < 0) j += (int64_t)n;
        return mem + (size_t)j * block;
    };
    for (; produced < frames; produced++) {
        if (p >= endfp) {
            if (!looping) { ended = true; break; }
            p %= endfp;
        }
        uint64_t idx = p >> 32;
        float *o = t + (size_t)produced * ch;
        if (step == ONE) {
            const BYTE *s = mem + (size_t)idx * block;
            for (unsigned c = 0; c < ch; c++) o[c] = fetch(s + c * bytes, kind);
        } else {
            float fr = (float)(uint32_t)p * (1.0f / 4294967296.0f);
            const BYTE *s0, *s1 = mem + (size_t)idx * block, *s2, *s3;
            if (idx >= 1 && idx + 2 < n) { s0 = s1 - block; s2 = s1 + block; s3 = s2 + block; }
            else { s0 = frame_ptr((int64_t)idx - 1); s2 = frame_ptr((int64_t)idx + 1); s3 = frame_ptr((int64_t)idx + 2); }
            float c0 = ((-0.5f * fr + 1.0f) * fr - 0.5f) * fr, c1 = (1.5f * fr - 2.5f) * fr * fr + 1.0f;
            float c2 = ((-1.5f * fr + 2.0f) * fr + 0.5f) * fr, c3 = (0.5f * fr - 0.5f) * fr * fr;
            for (unsigned c = 0; c < ch; c++) {
                float y0 = s0 ? fetch(s0 + c * bytes, kind) : 0.0f, y1 = fetch(s1 + c * bytes, kind);
                float y2 = s2 ? fetch(s2 + c * bytes, kind) : 0.0f, y3 = s3 ? fetch(s3 + c * bytes, kind) : 0.0f;
                o[c] = c0 * y0 + c1 * y1 + c2 * y2 + c3 * y3;
            }
        }
        p += step;
        unwrapped += step;
    }
    if (produced < frames) memset(t + (size_t)produced * ch, 0, (size_t)(frames - produced) * ch * sizeof(float));
    for (FxSlot &s : fx) s.core->process(t, frames);
    for (unsigned o = 0; o < dev->ch; o++) {
        const float *row = mat[o];
        bool any = false;
        for (unsigned s = 0; s < ch; s++) any = any || row[s] != 0.0f;
        if (!any) continue;
        float *a = acc + o;
        const unsigned dch = dev->ch;
        if (ch == 1) { float g = row[0]; for (UINT32 i = 0; i < frames; i++) a[(size_t)i * dch] += g * t[i]; }
        else if (ch == 2) { float g0 = row[0], g1 = row[1]; for (UINT32 i = 0; i < frames; i++) a[(size_t)i * dch] += g0 * t[2 * i] + g1 * t[2 * i + 1]; }
        else for (UINT32 i = 0; i < frames; i++) { float v = 0; for (unsigned s = 0; s < ch; s++) v += row[s] * t[(size_t)i * ch + s]; a[(size_t)i * dch] += v; }
    }
    /* cursor bookkeeping and notifications */
    uint64_t adv = (unwrapped >> 32) - (start >> 32);
    DWORD len = data->len;
    if (ended) {
        fire_range(dev, notifies, (DWORD)((start >> 32) * block), (n - (start >> 32)) * block, len);
        pos = 0;
        playing = false;
        fire_stop(dev, notifies);
        return;
    }
    /* a one-shot buffer whose last frame is all that is left (the fixed-point step falls short of the
     * end by a fraction: 44.1 kHz into 48 kHz ends exactly on a period) ends now, so its last position
     * notifications and the end come together, as on Windows (bug: GetStatus still said playing
     * when the notification at the last frames arrived, Wine's dsound.c notify test) */
    if (!looping && p < endfp && endfp - p < step) {
        fire_range(dev, notifies, (DWORD)((start >> 32) * block), (n - (start >> 32)) * block, len);
        pos = 0;
        playing = false;
        fire_stop(dev, notifies);
        return;
    }
    fire_range(dev, notifies, (DWORD)((start >> 32) * block), adv * block, len);
    pos = p >= endfp ? (looping ? p % endfp : p) : p;
    if (!looping && pos >= endfp) {   /* consumed exactly to the end */
        pos = 0;
        playing = false;
        fire_stop(dev, notifies);
        return;
    }
    dev_mixed = dev_mixed + frames < dev_mixed ? 0xFFFFFFFFu : dev_mixed + frames;
}

void Device::mix_locked(float *out, UINT32 frames)
{
    float *m = mix.data();
    memset(m, 0, (size_t)frames * ch * sizeof(float));
    if (level == DSSCL_WRITEPRIMARY) { if (primary && primary->playing) primary->mix(m, frames); }
    else for (Buffer *b : buffers) if (b->playing) b->mix(m, frames);
    for (UINT32 i = 0; i < frames; i++)
        for (unsigned c = 0; c < ch; c++) {
            float s = m[(size_t)i * ch + c] * master[c];
            out[(size_t)i * ch + c] = s > 1.0f ? 1.0f : s < -1.0f ? -1.0f : s;
        }
    mixed += frames;
}

/* ------------------------------------------------------------------ IDirectSoundBuffer8 */

HRESULT WINAPI Buffer::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    tt::IUnknown *r = nullptr;
    if (iid == IID_IUnknown || iid == IID_IDirectSoundBuffer || (iid == IID_IDirectSoundBuffer8 && !primary)) r = this;
    else if (iid == IID_IDirectSoundNotify && !primary && (flags & DSBCAPS_CTRLPOSITIONNOTIFY)) r = &notify_if;
    else if (iid == IID_IDirectSound3DBuffer && !primary && (flags & DSBCAPS_CTRL3D)) r = &b3d_if;
    else if (iid == IID_IDirectSound3DListener && primary && (flags & DSBCAPS_CTRL3D)) r = &lis_if;
    else if (iid == IID_IKsPropertySet) r = &ks_if;
    if (!r) return E_NOINTERFACE;
    r->AddRef();
    *out = r;
    return S_OK;
}

HRESULT WINAPI Buffer::GetCaps(DSBCAPS *caps)
{
    if (!caps || caps->dwSize < sizeof(DSBCAPS)) return DSERR_INVALIDPARAM;
    caps->dwFlags = flags | DSBCAPS_LOCSOFTWARE;
    tt::ScopedLock l(dev->lock);
    caps->dwBufferBytes = data ? data->len : 0;
    caps->dwUnlockTransferRate = 0;
    caps->dwPlayCpuOverhead = 0;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetCurrentPosition(DWORD *play, DWORD *write)
{
    tt::ScopedLock l(dev->lock);
    if (primary && dev->level != DSSCL_WRITEPRIMARY) {
        /* the primary buffer as the device plays it: a ring of the primary format's size */
        DWORD len = data ? data->len : 4096, blk = fmt.block ? fmt.block : 1;
        UINT32 pad = 0;
        if (dev->client && !dev->dead) dev->client->GetCurrentPadding(&pad);
        uint64_t played = dev->mixed > pad ? dev->mixed - pad : 0;
        DWORD p = (DWORD)((played * fmt.rate / dev->rate) * blk % len);
        if (play) *play = p;
        if (write) *write = (DWORD)(((uint64_t)p + (uint64_t)pad * fmt.rate / dev->rate * blk) % len) / blk * blk;
        return DS_OK_;
    }
    DWORD w = (DWORD)(pos >> 32) * fmt.block, pc = play_cursor_locked() * fmt.block;
    if (play) *play = pc;
    if (write) *write = w;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetFormat(WAVEFORMATEX *f, DWORD size, DWORD *written)
{
    tt::ScopedLock l(dev->lock);
    return get_format(primary ? dev->primary_fmt : wfx, f, size, written);
}

HRESULT WINAPI Buffer::GetVolume(LONG *v)
{
    if (!(flags & DSBCAPS_CTRLVOLUME)) return DSERR_CONTROLUNAVAIL;
    if (!v) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    *v = primary ? dev->master_vol : vol;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetPan(LONG *p)
{
    if (!(flags & DSBCAPS_CTRLPAN)) return DSERR_CONTROLUNAVAIL;
    if (!p) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    *p = primary ? dev->master_pan : pan;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetFrequency(DWORD *f)
{
    if (!f) return DSERR_INVALIDPARAM;
    if (primary) {
        if (!(flags & DSBCAPS_CTRLFREQUENCY)) return DSERR_CONTROLUNAVAIL;
        *f = dev->rate;
        return DS_OK_;
    }
    tt::ScopedLock l(dev->lock);
    *f = freq;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetStatus(DWORD *s)
{
    if (!s) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    *s = 0;
    if (lost) *s |= DSBSTATUS_BUFFERLOST;
    if (primary) {
        if (playing || (dev->level != DSSCL_WRITEPRIMARY && !dev->dead)) {
            for (Buffer *b : dev->buffers) if (b->playing) { *s |= DSBSTATUS_PLAYING | DSBSTATUS_LOOPING; break; }
            if (playing) *s |= DSBSTATUS_PLAYING | DSBSTATUS_LOOPING;
        }
        return DS_OK_;
    }
    if (playing) {
        *s |= DSBSTATUS_PLAYING;
        if (looping) *s |= DSBSTATUS_LOOPING;
    }
    /* a deferred buffer reports where it lives once it has resources (bug: a stopped buffer whose
     * AcquireResources succeeded said 0, Wine's Windows-verified dsound8.c test_AcquireResources) */
    if ((flags & DSBCAPS_LOCDEFER) && (playing || acquired)) *s |= DSBSTATUS_LOCSOFTWARE;
    return DS_OK_;
}

/* Windows tracks every locked piece (Wine's Windows-verified dsound.c test_lock): a piece cannot be
 * locked twice, Unlock frees the pieces whose start pointers it is given (sizes ignored), in order,
 * stopping at the first pointer that starts no locked piece. Bug: any Lock/Unlock went through. */
HRESULT WINAPI Buffer::Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD lflags)
{
    if (!p1 || !n1) { if (p1) *p1 = nullptr; return DSERR_INVALIDPARAM; }   /* only the first pointer is cleared then */
    *p1 = nullptr; *n1 = 0;   /* every output given is cleared on the other errors */
    if (p2) *p2 = nullptr;
    if (n2) *n2 = 0;
    tt::ScopedLock l(dev->lock);
    if (primary && dev->level != DSSCL_WRITEPRIMARY) return DSERR_PRIOLEVELNEEDED;
    if (lost) return DSERR_BUFFERLOST;
    DWORD len = data->len;
    if (lflags & DSBLOCK_FROMWRITECURSOR) offset = (DWORD)(pos >> 32) * fmt.block;
    if (lflags & DSBLOCK_ENTIREBUFFER) bytes = len;
    if (offset >= len || !bytes || bytes > len) return DSERR_INVALIDPARAM;
    DWORD a = bytes, b = 0;
    if (offset + bytes > len) { a = len - offset; b = p2 || n2 ? bytes - a : 0; }   /* without either second output the wrapped part is not locked: the caller could never unlock it */
    auto overlaps = [&](DWORD o, DWORD n) {
        for (auto &r : data->regions) if (o < r.first + r.second && r.first < o + n) return true;
        return false;
    };
    if (overlaps(offset, a) || (b && overlaps(0, b))) return DSERR_INVALIDPARAM;   /* already locked */
    data->regions.push_back({ offset, a });
    *p1 = data->mem + offset;
    *n1 = a;
    if (b) {
        data->regions.push_back({ 0, b });
        if (p2) *p2 = data->mem;
        if (n2) *n2 = b;
    }
    data->locked += (LONG)(a + b);
    return DS_OK_;
}

HRESULT WINAPI Buffer::Unlock(void *p1, DWORD n1, void *p2, DWORD n2)
{
    (void)n1; (void)n2;
    tt::ScopedLock l(dev->lock);
    if (primary && dev->level != DSSCL_WRITEPRIMARY) return DSERR_PRIOLEVELNEEDED;
    for (void *p : { p1, p2 }) {
        if (!p) continue;
        size_t i = 0;
        while (i < data->regions.size() && data->mem + data->regions[i].first != (BYTE *)p) i++;
        if (i == data->regions.size()) return DSERR_INVALIDPARAM;   /* starts no locked piece */
        data->locked -= (LONG)data->regions[i].second;
        data->regions.erase(data->regions.begin() + (long)i);
    }
    if (data->locked < 0) data->locked = 0;
    return DS_OK_;
}

HRESULT WINAPI Buffer::Play(DWORD r1, DWORD prio, DWORD pflags)
{
    (void)r1;
    tt::ScopedLock l(dev->lock);
    if (primary) {
        if (!(pflags & DSBPLAY_LOOPING)) return DSERR_INVALIDPARAM;
        playing = looping = true;
        return DS_OK_;
    }
    if (prio && !(flags & DSBCAPS_LOCDEFER)) return DSERR_INVALIDPARAM;
    if (lost || dev->dead) return DSERR_BUFFERLOST;
    looping = pflags & DSBPLAY_LOOPING;
    if (!playing) { playing = true; dev_mixed = 0; }
    acquired = true;
    return DS_OK_;
}

HRESULT WINAPI Buffer::Stop()
{
    tt::ScopedLock l(dev->lock);
    if (primary) { playing = false; return DS_OK_; }
    stop_locked(true);
    if (dev->npend) dev->flush_events();
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetCurrentPosition(DWORD p)
{
    if (primary) return DSERR_INVALIDCALL;
    tt::ScopedLock l(dev->lock);
    if (p >= data->len) return DSERR_INVALIDPARAM;
    pos = (uint64_t)(p / fmt.block) << 32;
    dev_mixed = 0;
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetFormat(const WAVEFORMATEX *f)
{
    if (!primary) return DSERR_INVALIDCALL;
    tt::ScopedLock l(dev->lock);
    if (dev->level == DSSCL_NORMAL) return DSERR_PRIOLEVELNEEDED;
    if (!f || !basic_format_ok(f)) return DSERR_INVALIDPARAM;
    if (f->wFormatTag == 0xFFFE && (f->cbSize < 22 || ((const WAVEFORMATEXTENSIBLE *)f)->wValidBitsPerSample > f->wBitsPerSample))
        return DSERR_INVALIDPARAM;
    if (f->nChannels > 2 && f->wFormatTag != 0xFFFE) return DSERR_ALLOCATED;
    /* the primary buffer (written by DSSCL_WRITEPRIMARY applications) is re-created in the format;
     * other levels only record it (since Vista the engine mixes in the endpoint's format) */
    Fmt nf;
    bool mixable = parse_format(f, &nf) == DS_OK_;
    if (dev->level == DSSCL_WRITEPRIMARY && !mixable) return DSERR_BADFORMAT;
    if (mixable) {
        HRESULT hr = alloc_primary(nf);
        if (hr != DS_OK_) return hr;
    } else fmt.rate = f->nSamplesPerSec, fmt.block = f->nBlockAlign;
    dev->primary_fmt = copy_format(f);
    recalc();
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetVolume(LONG v)
{
    if (!(flags & DSBCAPS_CTRLVOLUME)) return DSERR_CONTROLUNAVAIL;
    if (v > DSBVOLUME_MAX || v < DSBVOLUME_MIN) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    if (primary) { dev->master_vol = v; dev->recalc_master(); }
    else { vol = v; recalc(); }
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetPan(LONG p)
{
    if (p > DSBPAN_RIGHT || p < DSBPAN_LEFT) return DSERR_INVALIDPARAM;
    if (!(flags & DSBCAPS_CTRLPAN)) return DSERR_CONTROLUNAVAIL;
    tt::ScopedLock l(dev->lock);
    if (primary) { dev->master_pan = p; dev->recalc_master(); }
    else { pan = p; recalc(); }
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetFrequency(DWORD f)
{
    if (primary || !(flags & DSBCAPS_CTRLFREQUENCY)) return DSERR_CONTROLUNAVAIL;
    if (f == DSBFREQUENCY_ORIGINAL) f = fmt.rate;
    if (f < DSBFREQUENCY_MIN || f > DSBFREQUENCY_MAX) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    freq = f;
    recalc();
    return DS_OK_;
}

HRESULT WINAPI Buffer::Restore()
{
    tt::ScopedLock l(dev->lock);
    if (!lost) return DS_OK_;
    if (dev->level == DSSCL_WRITEPRIMARY && !primary) return DSERR_BUFFERLOST;   /* the primary buffer is still taken */
    lost = false;
    return DS_OK_;
}

HRESULT WINAPI Buffer::SetFX(DWORD count, DSEFFECTDESC *desc, DWORD *results)
{
    if (primary) return DSERR_CONTROLUNAVAIL;
    if ((count && !desc) || (!count && (desc || results))) return DSERR_INVALIDPARAM;
    if (!(flags & DSBCAPS_CTRLFX)) return DSERR_CONTROLUNAVAIL;
    {
        tt::ScopedLock l(dev->lock);
        if (playing || data->locked > 0) return DSERR_INVALIDCALL;
    }
    std::vector<FxSlot> slots;
    HRESULT hr = DS_OK_;
    for (DWORD i = 0; i < count; i++) {
        FxSlot s = { desc[i].guidDSFXClass, nullptr, nullptr };
        HRESULT r = create_fx(desc[i].guidDSFXClass, &s.obj, &s.core);
        if (r == S_OK && (desc[i].dwFlags & 0x1 /* DSFX_LOCHARDWARE */)) { s.obj->Release(); r = DSERR_FXUNAVAILABLE; }
        if (r != S_OK) {
            if (hr == DS_OK_) hr = r;
            if (results) results[i] = r == REGDB_E_CLASSNOTREG ? DSFXR_UNKNOWN : DSFXR_FAILED;
            continue;
        }
        s.core->configure(dev->rate, fmt.ch);
        if (results) results[i] = DSFXR_LOCSOFTWARE;
        slots.push_back(s);
    }
    if (hr != DS_OK_) {
        /* none are created: the effects that would have worked report DSFXR_PRESENT, the failed ones keep their
         * reason; the buffer is left without effects, its previous ones are gone too (Windows; bug: they stayed) */
        for (DWORD i = 0; results && i < count; i++) if (results[i] == DSFXR_LOCSOFTWARE) results[i] = DSFXR_PRESENT;
        for (FxSlot &s : slots) s.obj->Release();
        slots.clear();
    }
    std::vector<FxSlot> old;
    for (FxSlot &s : slots) if (s.core->dmo) dmo_attach(s.core->dmo, wfx.data(), wfx.size());   /* outside the device lock (lock order) */
    {
        tt::ScopedLock l(dev->lock);
        for (FxSlot &s : slots) s.core->lock = &dev->lock;
        old.swap(fx);
        fx.swap(slots);
        for (FxSlot &s : old) s.core->lock = nullptr;
    }
    for (FxSlot &s : old) { if (s.core->dmo) dmo_detach(s.core->dmo); s.obj->Release(); }
    return hr;
}

HRESULT WINAPI Buffer::AcquireResources(DWORD aflags, DWORD count, DWORD *results)
{
    (void)aflags;
    if (primary || !(flags & DSBCAPS_LOCDEFER)) return DSERR_INVALIDCALL;
    tt::ScopedLock l(dev->lock);
    if (count != fx.size() || (count && !results)) return DSERR_INVALIDPARAM;
    for (DWORD i = 0; i < count; i++) results[i] = DSFXR_LOCSOFTWARE;
    acquired = true;
    return DS_OK_;
}

HRESULT WINAPI Buffer::GetObjectInPath(const GUID &obj, DWORD index, const GUID &iid, void **out)
{
    if (!out) return DSERR_INVALIDPARAM;
    tt::IUnknown *found = nullptr;
    {
        tt::ScopedLock l(dev->lock);
        DWORD k = 0;
        for (FxSlot &s : fx)
            if ((obj == GUID_All_Objects || s.clsid == obj) && k++ == index) { found = s.obj; found->AddRef(); break; }
    }
    if (!found) return DSERR_OBJECTNOTFOUND;
    HRESULT hr = found->QueryInterface(iid, out);
    found->Release();
    return hr;
}

/* ------------------------------------------------------------------ IDirectSoundNotify */

HRESULT WINAPI Notify::SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos)
{
    if (count && !pos) return DSERR_INVALIDPARAM;
    if (count > 100000 /* DSBNOTIFICATIONS_MAX */) return DSERR_INVALIDPARAM;
    Buffer *b = o_;
    std::vector<DSBPOSITIONNOTIFY> n(pos, pos + count);
    tt::ScopedLock l(b->dev->lock);
    if (b->playing) return DSERR_INVALIDCALL;
    for (const DSBPOSITIONNOTIFY &x : n) if (x.dwOffset != DSBPN_OFFSETSTOP && x.dwOffset >= b->data->len) return DSERR_INVALIDPARAM;
    for (size_t i = 1; i < n.size(); i++)   /* stable: DSBPN_OFFSETSTOP first, then by offset */
        for (size_t j = i; j > 0; j--) {
            DWORD a = n[j - 1].dwOffset + 1, c = n[j].dwOffset + 1;   /* OFFSETSTOP wraps to 0 */
            if (a <= c) break;
            std::swap(n[j - 1], n[j]);
        }
    b->notifies.swap(n);
    return DS_OK_;
}

/* ------------------------------------------------------------------ IDirectSound3DBuffer */

bool vec_ok(float x, float y, float z) { return x == x && y == y && z == z; }   /* no NaN */

template <class F> HRESULT Buffer3D::set(DWORD apply, F f)
{
    if (apply > DS3D_DEFERRED) return DSERR_INVALIDPARAM;
    Buffer *b = o_;
    tt::ScopedLock l(b->dev->lock);
    f(b->pend3d);
    if (apply == DS3D_IMMEDIATE) { f(b->cur3d); b->recalc(); }
    else b->dirty3d = true;
    return DS_OK_;
}
HRESULT WINAPI Buffer3D::GetAllParameters(DS3DBUFFER *p)
{
    if (!p || p->dwSize != sizeof(DS3DBUFFER)) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(o_->dev->lock);
    *p = o_->pend3d;
    p->dwSize = sizeof(DS3DBUFFER);
    return DS_OK_;
}
#define GET3D(expr) do { tt::ScopedLock l(o_->dev->lock); const DS3DBUFFER &B = o_->pend3d; expr; } while (0)
HRESULT WINAPI Buffer3D::GetConeAngles(DWORD *in, DWORD *out)
{
    if (!in && !out) return DSERR_INVALIDPARAM;
    GET3D(if (in) *in = B.dwInsideConeAngle; if (out) *out = B.dwOutsideConeAngle);
    return DS_OK_;
}
HRESULT WINAPI Buffer3D::GetConeOrientation(D3DVECTOR *v) { if (!v) return DSERR_INVALIDPARAM; GET3D(*v = B.vConeOrientation); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetConeOutsideVolume(LONG *v) { if (!v) return DSERR_INVALIDPARAM; GET3D(*v = B.lConeOutsideVolume); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetMaxDistance(float *d) { if (!d) return DSERR_INVALIDPARAM; GET3D(*d = B.flMaxDistance); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetMinDistance(float *d) { if (!d) return DSERR_INVALIDPARAM; GET3D(*d = B.flMinDistance); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetMode(DWORD *m) { if (!m) return DSERR_INVALIDPARAM; GET3D(*m = B.dwMode); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetPosition(D3DVECTOR *v) { if (!v) return DSERR_INVALIDPARAM; GET3D(*v = B.vPosition); return DS_OK_; }
HRESULT WINAPI Buffer3D::GetVelocity(D3DVECTOR *v) { if (!v) return DSERR_INVALIDPARAM; GET3D(*v = B.vVelocity); return DS_OK_; }
#undef GET3D
bool params3d_ok(const DS3DBUFFER &p)
{
    return p.dwInsideConeAngle <= 360 && p.dwOutsideConeAngle <= 360 && p.dwInsideConeAngle <= p.dwOutsideConeAngle &&
           p.lConeOutsideVolume >= DSBVOLUME_MIN && p.lConeOutsideVolume <= DSBVOLUME_MAX && p.flMinDistance > 0 &&
           p.flMaxDistance > 0 && p.dwMode <= DS3DMODE_DISABLE && vec_ok(p.vPosition.x, p.vPosition.y, p.vPosition.z) &&
           vec_ok(p.vVelocity.x, p.vVelocity.y, p.vVelocity.z) && vec_ok(p.vConeOrientation.x, p.vConeOrientation.y, p.vConeOrientation.z);
}
HRESULT WINAPI Buffer3D::SetAllParameters(const DS3DBUFFER *p, DWORD apply)
{
    if (!p || p->dwSize != sizeof(DS3DBUFFER) || !params3d_ok(*p)) return DSERR_INVALIDPARAM;
    DS3DBUFFER v = *p;
    return set(apply, [&](DS3DBUFFER &b) { b = v; });
}
HRESULT WINAPI Buffer3D::SetConeAngles(DWORD in, DWORD out, DWORD apply)
{
    if (in > 360 || out > 360 || in > out) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.dwInsideConeAngle = in; b.dwOutsideConeAngle = out; });
}
HRESULT WINAPI Buffer3D::SetConeOrientation(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.vConeOrientation = { x, y, z }; });
}
HRESULT WINAPI Buffer3D::SetConeOutsideVolume(LONG v, DWORD apply)
{
    if (v < DSBVOLUME_MIN || v > DSBVOLUME_MAX) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.lConeOutsideVolume = v; });
}
HRESULT WINAPI Buffer3D::SetMaxDistance(float d, DWORD apply)
{
    if (!(d > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.flMaxDistance = d; });
}
HRESULT WINAPI Buffer3D::SetMinDistance(float d, DWORD apply)
{
    if (!(d > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.flMinDistance = d; });
}
HRESULT WINAPI Buffer3D::SetMode(DWORD m, DWORD apply)
{
    if (m > DS3DMODE_DISABLE) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.dwMode = m; });
}
/* positions may be NaN (Windows takes and returns them, Wine's ds3d.c; bug: DSERR_INVALIDPARAM) */
HRESULT WINAPI Buffer3D::SetPosition(float x, float y, float z, DWORD apply)
{
    return set(apply, [&](DS3DBUFFER &b) { b.vPosition = { x, y, z }; });
}
HRESULT WINAPI Buffer3D::SetVelocity(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.vVelocity = { x, y, z }; });
}

/* ------------------------------------------------------------------ IDirectSound3DListener */

template <class F> HRESULT Listener3D::set(DWORD apply, F f)
{
    if (apply > DS3D_DEFERRED) return DSERR_INVALIDPARAM;
    Device *d = o_->dev;
    tt::ScopedLock l(d->lock);
    f(d->lis.pend);
    if (apply == DS3D_IMMEDIATE) { f(d->lis.cur); d->recalc_3d_all(); }
    else d->lis.dirty = true;
    return DS_OK_;
}
#define GETL(expr) do { tt::ScopedLock l(o_->dev->lock); const DS3DLISTENER &L = o_->dev->lis.pend; expr; } while (0)
HRESULT WINAPI Listener3D::GetAllParameters(DS3DLISTENER *p)
{
    if (!p || p->dwSize != sizeof(DS3DLISTENER)) return DSERR_INVALIDPARAM;
    GETL(*p = L; p->dwSize = sizeof(DS3DLISTENER));
    return DS_OK_;
}
HRESULT WINAPI Listener3D::GetDistanceFactor(float *f) { if (!f) return DSERR_INVALIDPARAM; GETL(*f = L.flDistanceFactor); return DS_OK_; }
HRESULT WINAPI Listener3D::GetDopplerFactor(float *f) { if (!f) return DSERR_INVALIDPARAM; GETL(*f = L.flDopplerFactor); return DS_OK_; }
HRESULT WINAPI Listener3D::GetOrientation(D3DVECTOR *front, D3DVECTOR *top)
{
    if (!front || !top) return DSERR_INVALIDPARAM;
    GETL(*front = L.vOrientFront; *top = L.vOrientTop);
    return DS_OK_;
}
HRESULT WINAPI Listener3D::GetPosition(D3DVECTOR *v) { if (!v) return DSERR_INVALIDPARAM; GETL(*v = L.vPosition); return DS_OK_; }
HRESULT WINAPI Listener3D::GetRolloffFactor(float *f) { if (!f) return DSERR_INVALIDPARAM; GETL(*f = L.flRolloffFactor); return DS_OK_; }
HRESULT WINAPI Listener3D::GetVelocity(D3DVECTOR *v) { if (!v) return DSERR_INVALIDPARAM; GETL(*v = L.vVelocity); return DS_OK_; }
#undef GETL
bool orient_ok(const D3DVECTOR &f, const D3DVECTOR &t)
{
    V3 a = v3(f), b = v3(t);
    return vec_ok(a.x, a.y, a.z) && vec_ok(b.x, b.y, b.z) && len(a) > 0 && len(b) > 0 && len(cross(a, b)) > 1e-6f * len(a) * len(b);
}
bool listener_ok(const DS3DLISTENER &l)
{
    return l.flDistanceFactor > 0 && l.flRolloffFactor >= 0 && l.flRolloffFactor <= 10 && l.flDopplerFactor >= 0 && l.flDopplerFactor <= 10 &&
           vec_ok(l.vPosition.x, l.vPosition.y, l.vPosition.z) && vec_ok(l.vVelocity.x, l.vVelocity.y, l.vVelocity.z) &&
           orient_ok(l.vOrientFront, l.vOrientTop);
}
HRESULT WINAPI Listener3D::SetAllParameters(const DS3DLISTENER *p, DWORD apply)
{
    if (!p || p->dwSize != sizeof(DS3DLISTENER) || !listener_ok(*p)) return DSERR_INVALIDPARAM;
    DS3DLISTENER v = *p;
    return set(apply, [&](DS3DLISTENER &l) { l = v; });
}
HRESULT WINAPI Listener3D::SetDistanceFactor(float f, DWORD apply)
{
    if (!(f > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flDistanceFactor = f; });
}
HRESULT WINAPI Listener3D::SetDopplerFactor(float f, DWORD apply)
{
    if (!(f >= 0 && f <= 10)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flDopplerFactor = f; });
}
HRESULT WINAPI Listener3D::SetOrientation(float xf, float yf, float zf, float xt, float yt, float zt, DWORD apply)
{
    D3DVECTOR f = { xf, yf, zf }, t = { xt, yt, zt };
    if (!orient_ok(f, t)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.vOrientFront = f; l.vOrientTop = t; });
}
HRESULT WINAPI Listener3D::SetPosition(float x, float y, float z, DWORD apply)
{
    return set(apply, [&](DS3DLISTENER &l) { l.vPosition = { x, y, z }; });
}
HRESULT WINAPI Listener3D::SetRolloffFactor(float f, DWORD apply)
{
    if (!(f >= 0 && f <= 10)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flRolloffFactor = f; });
}
HRESULT WINAPI Listener3D::SetVelocity(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.vVelocity = { x, y, z }; });
}
/* applies every deferred listener and buffer setting of the device at once */
HRESULT WINAPI Listener3D::CommitDeferredSettings()
{
    Device *d = o_->dev;
    tt::ScopedLock l(d->lock);
    bool all = d->lis.dirty;
    if (all) { d->lis.cur = d->lis.pend; d->lis.dirty = false; }
    for (Buffer *b : d->buffers) {
        if (!(b->flags & DSBCAPS_CTRL3D)) continue;
        if (b->dirty3d) { b->cur3d = b->pend3d; b->dirty3d = false; b->recalc(); }
        else if (all) b->recalc();
    }
    return DS_OK_;
}

/* ------------------------------------------------------------------ IDirectSound8 */

/* Reference counting as dsound does it: IDirectSound/IDirectSound8 share one count, IUnknown has its
 * own (Wine's Windows-verified dsound8.c), and the object lives while any interface has references.
 * Inside a full-duplex object the counts feed the duplex object's instead, and IUnknown is its. */
class FullDuplex;
void duplex_iface_up(FullDuplex *f);
void duplex_iface_down(FullDuplex *f);
tt::IUnknown *duplex_unknown(FullDuplex *f);
HRESULT duplex_qi(FullDuplex *f, const GUID &iid, void **out);

class DSound final : public IDirectSound {
    LONG ref_ = 1, ifaces_ = 1;
    TearOff<tt::IUnknown, DSound> unk_{ this };
public:
    Device *dev = nullptr;
    bool ds8;
    FullDuplex *owner = nullptr;   /* part of a full-duplex object: no counts of its own */
    explicit DSound(bool v8, FullDuplex *fd = nullptr) : ds8(v8), owner(fd) { if (fd) ref_ = ifaces_ = 0; }
    void *mta_cookie = nullptr;
    void iface_up() { if (owner) duplex_iface_up(owner); else __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { if (owner) duplex_iface_down(owner); else if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) delete this; }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) iface_down();
        return (ULONG)r;
    }
    ~DSound()
    {
        typedef HRESULT (WINAPI *dec_t)(void *);
        if (mta_cookie) if (auto dec = (dec_t)tt_builtin_lookup("ole32", "CoDecrementMTAUsage")) dec(mta_cookie);
        if (!dev) return;
        dev->shutdown();
        pthread_mutex_lock(&dev->lock);
        for (Buffer *b : dev->buffers) b->playing = false;
        Buffer *p = dev->primary;
        dev->primary = nullptr;
        pthread_mutex_unlock(&dev->lock);
        if (p) delete p;   /* the primary buffer belongs to the object */
        dev->release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (iid == IID_IDirectSound || (ds8 && iid == IID_IDirectSound8)) { AddRef(); *out = this; return S_OK; }
        if (iid == IID_IUnknown) { tt::IUnknown *u = owner ? duplex_unknown(owner) : &unk_; u->AddRef(); *out = u; return S_OK; }
        if (owner) return duplex_qi(owner, iid, out);   /* the duplex object's other interfaces */
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateSoundBuffer(const DSBUFFERDESC *desc, IDirectSoundBuffer **out, tt::IUnknown *outer) override;
    HRESULT WINAPI GetCaps(DSCAPS *caps) override;
    HRESULT WINAPI DuplicateSoundBuffer(IDirectSoundBuffer *src, IDirectSoundBuffer **out) override;
    HRESULT WINAPI SetCooperativeLevel(HWND hwnd, DWORD level) override;
    HRESULT WINAPI Compact() override
    {
        if (!dev) return DSERR_UNINITIALIZED;
        tt::ScopedLock l(dev->lock);
        return dev->level < DSSCL_PRIORITY ? DSERR_PRIOLEVELNEEDED : DS_OK_;
    }
    HRESULT WINAPI GetSpeakerConfig(DWORD *config) override
    {
        if (!dev) return DSERR_UNINITIALIZED;
        if (!config) return DSERR_INVALIDPARAM;
        *config = dev->speaker_config();
        return DS_OK_;
    }
    /* the speaker layout is the endpoint's (set in the desktop's sound settings): a no-op since Vista */
    HRESULT WINAPI SetSpeakerConfig(DWORD) override { return dev ? DS_OK_ : DSERR_UNINITIALIZED; }
    HRESULT WINAPI Initialize(const GUID *guid) override;
    HRESULT WINAPI VerifyCertification(DWORD *certified) override
    {
        if (!dev) return DSERR_UNINITIALIZED;
        if (!certified) return DSERR_INVALIDPARAM;
        *certified = 0;   /* DS_CERTIFIED */
        return DS_OK_;
    }
};

HRESULT WINAPI DSound::Initialize(const GUID *guid)
{
    if (dev) return DSERR_ALREADYINITIALIZED;
    IMMDevice_ *mm = nullptr;
    GUID g;
    HRESULT hr = find_endpoint(0 /* eRender */, guid, &mm, &g);
    if (hr != DS_OK_) return hr;
    Device *d = new Device();
    d->ds8 = ds8;
    d->guid = g;
    WAVEFORMATEX pf = { 1, 2, 22050, 22050 * 2, 2, 8, 0 };   /* Windows' initial primary format: 22.05 kHz 8-bit stereo */
    d->primary_fmt = copy_format(&pf);
    hr = d->open(mm);
    mm->Release();
    if (hr != DS_OK_) { d->shutdown(); d->release(); return hr; }
    dev = d;
    /* an initialized DirectSound object keeps the multithreaded apartment alive, so uninitialized
     * threads are in the implicit MTA meanwhile (Windows; Wine's dsound.c apartment checks) */
    typedef HRESULT (WINAPI *inc_t)(void **);
    if (auto inc = (inc_t)tt_builtin_lookup("ole32", "CoIncrementMTAUsage")) inc(&mta_cookie);
    return DS_OK_;
}

HRESULT WINAPI DSound::GetCaps(DSCAPS *c)
{
    if (!dev) return DSERR_UNINITIALIZED;
    if (!c || c->dwSize < sizeof(DSCAPS)) return DSERR_INVALIDPARAM;
    DWORD size = c->dwSize;
    memset(c, 0, sizeof *c);
    c->dwSize = size;
    c->dwFlags = DSCAPS_PRIMARYMONO | DSCAPS_PRIMARYSTEREO | DSCAPS_PRIMARY8BIT | DSCAPS_PRIMARY16BIT | DSCAPS_CONTINUOUSRATE |
                 DSCAPS_CERTIFIED | DSCAPS_SECONDARYMONO | DSCAPS_SECONDARYSTEREO | DSCAPS_SECONDARY8BIT | DSCAPS_SECONDARY16BIT;
    c->dwMinSecondarySampleRate = DSBFREQUENCY_MIN;
    c->dwMaxSecondarySampleRate = DSBFREQUENCY_MAX;
    c->dwPrimaryBuffers = 1;
    c->dwMaxHwMixingAllBuffers = c->dwMaxHwMixingStaticBuffers = c->dwMaxHwMixingStreamingBuffers = 1;
    return DS_OK_;
}

HRESULT WINAPI DSound::CreateSoundBuffer(const DSBUFFERDESC *desc, IDirectSoundBuffer **out, tt::IUnknown *outer)
{
    if (!dev) return DSERR_UNINITIALIZED;
    if (!desc || (desc->dwSize != sizeof(DSBUFFERDESC) && desc->dwSize != sizeof(DSBUFFERDESC1)) || !out) return DSERR_INVALIDPARAM;
    *out = nullptr;
    if (outer) return DSERR_NOAGGREGATION;
    DWORD fl = desc->dwFlags;
    if ((fl & DSBCAPS_LOCHARDWARE) && (fl & DSBCAPS_LOCSOFTWARE)) return DSERR_INVALIDPARAM;
    if ((fl & DSBCAPS_LOCDEFER) && (fl & (DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE))) return DSERR_INVALIDPARAM;
    if (fl & DSBCAPS_PRIMARYBUFFER) {
        if (desc->lpwfxFormat || (fl & DSBCAPS_CTRLFX)) return DSERR_INVALIDPARAM;
        tt::ScopedLock l(dev->lock);
        if (!dev->primary) {
            Buffer *p = new Buffer(dev, true);
            p->ref_ = 0; p->ifaces_ = 0;
            p->flags = (fl & ~(DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE)) | DSBCAPS_LOCSOFTWARE;
            Fmt pf;
            if (parse_format((const WAVEFORMATEX *)dev->primary_fmt.data(), &pf) != DS_OK_) pf = Fmt();
            if (p->alloc_primary(pf) != DS_OK_) { delete p; return DSERR_OUTOFMEMORY; }
            p->recalc();
            dev->primary = p;
        } else if (!dev->primary->ref_) {   /* re-created after the last release: takes the new description's controls */
            dev->primary->flags = (fl & ~(DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE)) | DSBCAPS_LOCSOFTWARE;
        }
        dev->primary->AddRef();
        *out = dev->primary;
        return DS_OK_;
    }
    if (fl & DSBCAPS_LOCHARDWARE) return DSERR_UNSUPPORTED;   /* no hardware mixing since Vista */
    const WAVEFORMATEX *w = desc->lpwfxFormat;
    if (!w) return DSERR_INVALIDPARAM;
    Fmt f;
    HRESULT hr = parse_format(w, &f);
    if (hr != DS_OK_) return hr;
    if (desc->dwBufferBytes < DSBSIZE_MIN || desc->dwBufferBytes > DSBSIZE_MAX) return DSERR_INVALIDPARAM;
    if (ds8 && (fl & DSBCAPS_CTRL3D) && w->nChannels != 1) return DSERR_INVALIDPARAM;
    if (ds8 && (fl & DSBCAPS_CTRL3D) && (fl & DSBCAPS_CTRLPAN)) return DSERR_INVALIDPARAM;
    if (fl & DSBCAPS_CTRLFX) {
        if (!ds8) return DSERR_DS8_REQUIRED;
        if ((uint64_t)desc->dwBufferBytes * 1000 < (uint64_t)w->nAvgBytesPerSec * 150 /* DSBSIZE_FX_MIN ms */) return DSERR_BUFFERTOOSMALL;
    }
    HRESULT ok = DS_OK_;
    if ((fl & DSBCAPS_CTRL3D) && desc->dwSize == sizeof(DSBUFFERDESC) &&
        (desc->guid3DAlgorithm == DS3DALG_HRTF_FULL || desc->guid3DAlgorithm == DS3DALG_HRTF_LIGHT))
        ok = DS_NO_VIRTUALIZATION;   /* the HRTF algorithms are gone since Vista: plain panning instead */
    DWORD len = (desc->dwBufferBytes + f.block - 1) / f.block * f.block;
    BYTE *mem = (BYTE *)calloc(1, len);
    if (!mem) return DSERR_OUTOFMEMORY;
    Buffer *b = new Buffer(dev, false);
    b->data = new Shared();
    b->data->mem = mem;
    b->data->len = len;
    b->flags = fl;
    b->wfx = copy_format(w);
    b->fmt = f;
    b->freq = f.rate;
    {
        tt::ScopedLock l(dev->lock);
        b->lost = dev->level == DSSCL_WRITEPRIMARY;
        b->recalc();
        dev->buffers.push_back(b);
    }
    *out = b;
    return ok;
}

HRESULT WINAPI DSound::DuplicateSoundBuffer(IDirectSoundBuffer *src, IDirectSoundBuffer **out)
{
    if (!dev) return DSERR_UNINITIALIZED;
    if (!src || !out) return DSERR_INVALIDPARAM;
    *out = nullptr;
    tt::ScopedLock l(dev->lock);
    Buffer *s = nullptr;
    for (Buffer *b : dev->buffers) if (static_cast<IDirectSoundBuffer *>(b) == src) s = b;
    if (!s) return DSERR_INVALIDCALL;   /* the primary buffer, or a buffer of another device */
    if (s->flags & DSBCAPS_CTRLFX) return DSERR_INVALIDCALL;
    Buffer *b = new Buffer(dev, false);
    b->data = s->data;
    __atomic_add_fetch(&s->data->refs, 1, __ATOMIC_ACQ_REL);
    b->flags = s->flags;
    b->wfx = s->wfx;
    b->fmt = s->fmt;
    b->freq = s->freq;
    b->vol = s->vol;
    b->pan = s->pan;
    b->cur3d = s->cur3d;
    b->pend3d = s->pend3d;
    b->lost = s->lost;
    b->recalc();
    dev->buffers.push_back(b);
    *out = b;
    return DS_OK_;
}

HRESULT WINAPI DSound::SetCooperativeLevel(HWND hwnd, DWORD level)
{
    (void)hwnd;
    if (!dev) return DSERR_UNINITIALIZED;
    if (level < DSSCL_NORMAL || level > DSSCL_WRITEPRIMARY) return DSERR_INVALIDPARAM;
    tt::ScopedLock l(dev->lock);
    if (level == DSSCL_WRITEPRIMARY && dev->level != DSSCL_WRITEPRIMARY) {
        /* the application takes over the primary buffer: secondary buffers stop and are lost */
        for (Buffer *b : dev->buffers) { b->stop_locked(false); b->lost = true; }
        if (dev->primary) {
            dev->primary->playing = false;
            memset(dev->primary->data->mem, dev->primary->fmt.kind == K_U8 ? 0x80 : 0, dev->primary->data->len);
            dev->primary->pos = 0;
        }
    } else if (level != DSSCL_WRITEPRIMARY && dev->level == DSSCL_WRITEPRIMARY && dev->primary) {
        dev->primary->playing = false;
        dev->primary->lost = true;   /* its memory is no longer the device's (Restore succeeds) */
    }
    dev->level = level;
    if (dev->npend) dev->flush_events();
    return DS_OK_;
}

/* ------------------------------------------------------------------ enumeration */

typedef BOOL (WINAPI *DSENUMCALLBACKW)(GUID *guid, const WCHAR *desc, const WCHAR *module, void *ctx);
typedef BOOL (WINAPI *DSENUMCALLBACKA)(GUID *guid, const char *desc, const char *module, void *ctx);

HRESULT enumerate(int flow, DSENUMCALLBACKW cb, void *ctx)
{
    if (!cb) return DSERR_INVALIDPARAM;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return DS_OK_;
    IMMDeviceCollection_ *c = nullptr;
    UINT n = 0;
    if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) != S_OK || c->GetCount(&n) != S_OK || !n) {
        if (c) c->Release();
        en->Release();
        return DS_OK_;
    }
    struct Dev { GUID guid; WCHAR *name, *id; };
    std::vector<Dev> list;
    IMMDevice_ *def = nullptr;
    GUID defguid = {};
    bool have_def = en->GetDefaultAudioEndpoint(flow, 1 /* eMultimedia */, &def) == S_OK && endpoint_guid(def, &defguid, nullptr);
    for (UINT i = 0; i < n; i++) {
        IMMDevice_ *d = nullptr;
        Dev e = {};
        if (c->Item(i, &d) != S_OK) continue;
        if (endpoint_guid(d, &e.guid, &e.name) && d->GetId(&e.id) == S_OK) {
            if (have_def && e.guid == defguid) list.insert(list.begin(), e);   /* the default device comes first */
            else list.push_back(e);
        } else tt_heap_free(e.name);
        d->Release();
    }
    if (def) def->Release();
    c->Release();
    en->Release();
    const WCHAR *primary_w = (const WCHAR *)u"Primary Sound Driver", *capture_w = (const WCHAR *)u"Primary Sound Capture Driver", *empty = (const WCHAR *)u"";
    bool go = cb(nullptr, flow ? capture_w : primary_w, empty, ctx);
    for (Dev &e : list) {
        if (go) go = cb(&e.guid, e.name ? e.name : empty, e.id, ctx);
        tt_heap_free(e.name);
        tt_heap_free(e.id);
    }
    return DS_OK_;
}

struct EnumA { DSENUMCALLBACKA cb; void *ctx; };
BOOL WINAPI enum_a(GUID *guid, const WCHAR *desc, const WCHAR *module, void *ctx)
{
    EnumA *e = (EnumA *)ctx;
    auto conv = [](const WCHAR *w) {
        int n = k32().WideCharToMultiByte(0 /* CP_ACP */, 0, w, -1, nullptr, 0, nullptr, nullptr);
        std::vector<char> s(n > 0 ? n : 1, 0);
        if (n > 0) k32().WideCharToMultiByte(0, 0, w, -1, s.data(), n, nullptr, nullptr);
        return s;
    };
    std::vector<char> d = conv(desc), m = conv(module);
    return e->cb(guid, d.data(), m.data(), e->ctx);
}

/* ------------------------------------------------------------------ capture */

class CaptureBuffer;
class CaptureNotify final : public TearOff<IDirectSoundNotify, CaptureBuffer> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos) override;
};

class CaptureBuffer final : public IDirectSoundCaptureBuffer {
public:
    LONG ref_ = 1, ifaces_ = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    IAudioClient_ *client = nullptr;
    IAudioCaptureClient_ *cap = nullptr;
    HANDLE event = nullptr, quit = nullptr, thread = nullptr;
    BYTE *mem = nullptr;
    DWORD len = 0, block = 1, flags = 0, pos = 0;
    BYTE silence = 0;
    std::vector<BYTE> wfx;
    bool capturing = false, looping = false, running = false;
    std::vector<DSBPOSITIONNOTIFY> notifies;
    HANDLE pend[64];
    unsigned npend = 0;
    CaptureNotify notify_if{ this };

    ~CaptureBuffer()
    {
        if (thread) {
            k32().SetEvent(quit);
            k32().WaitForSingleObject(thread, INFINITE);
            k32().CloseHandle(thread);
        }
        if (client) client->Stop();
        if (cap) cap->Release();
        if (client) client->Release();
        if (event) k32().CloseHandle(event);
        if (quit) k32().CloseHandle(quit);
        free(mem);
    }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) delete this; }
    void queue(HANDLE h) { if (!h) return; if (npend < 64) pend[npend++] = h; else k32().SetEvent(h); }
    void flush()   /* lock held: signals unlocked */
    {
        HANDLE hs[64];
        unsigned n = npend;
        memcpy(hs, pend, n * sizeof *hs);
        npend = 0;
        pthread_mutex_unlock(&lock);
        for (unsigned i = 0; i < n; i++) k32().SetEvent(hs[i]);
        pthread_mutex_lock(&lock);
    }
    void stop_locked()
    {
        if (!capturing) return;
        capturing = false;
        for (const DSBPOSITIONNOTIFY &x : notifies) { if (x.dwOffset != DSBPN_OFFSETSTOP) break; queue(x.hEventNotify); }
    }
    void store(const BYTE *src, DWORD bytes, bool silent)   /* lock held */
    {
        DWORD from = pos, done = 0;
        bool ended = false;
        while (done < bytes) {
            DWORD n = len - pos < bytes - done ? len - pos : bytes - done;
            if (silent) memset(mem + pos, silence, n); else memcpy(mem + pos, src + done, n);
            done += n;
            pos += n;
            if (pos == len) { pos = 0; if (!looping) { ended = true; break; } }
        }
        Device *none = nullptr;
        (void)none;
        for (const DSBPOSITIONNOTIFY &x : notifies) {
            if (x.dwOffset == DSBPN_OFFSETSTOP) continue;
            uint64_t off = x.dwOffset >= from ? x.dwOffset - from : (uint64_t)x.dwOffset + len - from;
            if (done >= len || off < done) queue(x.hEventNotify);
        }
        if (ended) stop_locked();
    }
    void run()
    {
        HANDLE hs[2] = { quit, event };
        for (;;) {
            if (k32().WaitForMultipleObjects(2, hs, FALSE, 100) == 0) break;
            pthread_mutex_lock(&lock);
            for (;;) {
                BYTE *d = nullptr;
                UINT32 n = 0;
                DWORD f = 0;
                if (cap->GetBuffer(&d, &n, &f, nullptr, nullptr) != S_OK || !n) break;
                if (capturing) store(d, n * block, f & 0x2 /* AUDCLNT_BUFFERFLAGS_SILENT */);
                cap->ReleaseBuffer(n);
            }
            if (npend) flush();
            pthread_mutex_unlock(&lock);
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = nullptr;
        tt::IUnknown *r = nullptr;
        if (iid == IID_IUnknown || iid == IID_IDirectSoundCaptureBuffer || iid == IID_IDirectSoundCaptureBuffer8) r = this;
        else if (iid == IID_IDirectSoundNotify) r = &notify_if;
        if (!r) return E_NOINTERFACE;
        r->AddRef();
        *out = r;
        return S_OK;
    }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) iface_down();
        return (ULONG)r;
    }
    HRESULT WINAPI GetCaps(DSCBCAPS *c) override
    {
        if (!c || c->dwSize < sizeof(DSCBCAPS)) return DSERR_INVALIDPARAM;
        c->dwFlags = flags;
        c->dwBufferBytes = len;
        c->dwReserved = 0;
        return DS_OK_;
    }
    HRESULT WINAPI GetCurrentPosition(DWORD *capture, DWORD *read) override
    {
        tt::ScopedLock l(lock);
        if (capture) *capture = pos;
        if (read) *read = pos;
        return DS_OK_;
    }
    HRESULT WINAPI GetFormat(WAVEFORMATEX *f, DWORD size, DWORD *written) override
    {
        DWORD need = (DWORD)wfx.size();
        if (size > need) size = need;
        if (f) { memcpy(f, wfx.data(), size); if (written) *written = size; return DS_OK_; }
        if (!written) return DSERR_INVALIDPARAM;
        *written = need;
        return DS_OK_;
    }
    HRESULT WINAPI GetStatus(DWORD *s) override
    {
        if (!s) return DSERR_INVALIDPARAM;
        tt::ScopedLock l(lock);
        *s = capturing ? DSCBSTATUS_CAPTURING | (looping ? (DWORD)DSCBSTATUS_LOOPING : 0u) : 0u;
        return DS_OK_;
    }
    HRESULT WINAPI Initialize(IDirectSoundCapture *, const DSCBUFFERDESC *) override { return DSERR_ALREADYINITIALIZED; }
    HRESULT WINAPI Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD lflags) override
    {
        if (!p1 || !n1) return DSERR_INVALIDPARAM;
        if (lflags & DSCBLOCK_ENTIREBUFFER) bytes = len;
        if (offset >= len || !bytes || bytes > len) return DSERR_INVALIDPARAM;
        *p1 = mem + offset;
        if (offset + bytes <= len) { *n1 = bytes; if (p2) *p2 = nullptr; if (n2) *n2 = 0; }
        else { *n1 = len - offset; if (p2) *p2 = mem; if (n2) *n2 = bytes - *n1; }
        return DS_OK_;
    }
    HRESULT WINAPI Start(DWORD sflags) override
    {
        tt::ScopedLock l(lock);
        looping = sflags & DSCBSTART_LOOPING;
        if (capturing) return DS_OK_;
        if (!running) {
            if (client->Start() != S_OK) return DSERR_NODRIVER;
            running = true;
        }
        capturing = true;
        return DS_OK_;
    }
    HRESULT WINAPI Stop() override
    {
        tt::ScopedLock l(lock);
        if (running) { client->Stop(); client->Reset(); running = false; }
        stop_locked();
        if (npend) flush();
        return DS_OK_;
    }
    HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) override
    {
        if (!p1) return DSERR_INVALIDPARAM;
        auto inside = [&](void *p, DWORD n) { return !p || ((BYTE *)p >= mem && (BYTE *)p < mem + len && (size_t)(mem + len - (BYTE *)p) >= n); };
        if (!inside(p1, n1) || (p2 && !inside(p2, n2))) return DSERR_INVALIDPARAM;
        return DS_OK_;
    }
    HRESULT WINAPI GetObjectInPath(const GUID &, DWORD, const GUID &, void **out) override
    {
        if (!out) return DSERR_INVALIDPARAM;
        return DSERR_CONTROLUNAVAIL;   /* capture buffers carry no effects */
    }
    HRESULT WINAPI GetFXStatus(DWORD count, DWORD *status) override
    {
        if (count && !status) return DSERR_INVALIDPARAM;
        return count ? DSERR_INVALIDPARAM : DS_OK_;
    }
};

HRESULT WINAPI CaptureNotify::SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos)
{
    if (count && !pos) return DSERR_INVALIDPARAM;
    if (count > 100000) return DSERR_INVALIDPARAM;
    CaptureBuffer *b = o_;
    std::vector<DSBPOSITIONNOTIFY> n(pos, pos + count);
    tt::ScopedLock l(b->lock);
    if (b->capturing) return DSERR_INVALIDCALL;
    for (const DSBPOSITIONNOTIFY &x : n) if (x.dwOffset != DSBPN_OFFSETSTOP && x.dwOffset >= b->len) return DSERR_INVALIDPARAM;
    for (size_t i = 1; i < n.size(); i++)
        for (size_t j = i; j > 0 && n[j - 1].dwOffset + 1 > n[j].dwOffset + 1; j--) std::swap(n[j - 1], n[j]);
    b->notifies.swap(n);
    return DS_OK_;
}

class DSoundCapture final : public IDirectSoundCapture {
    LONG ref_ = 1, ifaces_ = 1;
    TearOff<tt::IUnknown, DSoundCapture> unk_{ this };
public:
    IMMDevice_ *mm = nullptr;
    GUID guid = {};
    unsigned channels = 2;
    FullDuplex *owner = nullptr;   /* as DSound */
    explicit DSoundCapture(FullDuplex *fd = nullptr) : owner(fd) { if (fd) ref_ = ifaces_ = 0; }
    ~DSoundCapture() { if (mm) mm->Release(); }
    void iface_up() { if (owner) duplex_iface_up(owner); else __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { if (owner) duplex_iface_down(owner); else if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) delete this; }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) iface_down();
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IDirectSoundCapture) { AddRef(); *out = this; return S_OK; }
        if (iid == IID_IUnknown) { tt::IUnknown *u = owner ? duplex_unknown(owner) : &unk_; u->AddRef(); *out = u; return S_OK; }
        if (owner) return duplex_qi(owner, iid, out);
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(const GUID *g) override
    {
        if (mm) return DSERR_ALREADYINITIALIZED;
        HRESULT hr = find_endpoint(1 /* eCapture */, g, &mm, &guid);
        if (hr != DS_OK_) return hr;
        IAudioClient_ *c = nullptr;
        WAVEFORMATEX *mf = nullptr;
        if (mm->Activate(IID_IAudioClient_, 1, nullptr, (void **)&c) == S_OK) {
            if (c->GetMixFormat(&mf) == S_OK && mf) { channels = mf->nChannels; tt_heap_free(mf); }
            c->Release();
        }
        return DS_OK_;
    }
    HRESULT WINAPI GetCaps(DSCCAPS *c) override
    {
        if (!mm) return DSERR_UNINITIALIZED;
        if (!c || c->dwSize < sizeof(DSCCAPS)) return DSERR_INVALIDPARAM;
        c->dwFlags = DSCCAPS_MULTIPLECAPTURE | DSCAPS_CERTIFIED;
        c->dwFormats = 0xFFFFF;   /* every WAVE_FORMAT_* rate/size/channel combination (the engine converts) */
        c->dwChannels = channels;
        return DS_OK_;
    }
    HRESULT WINAPI CreateCaptureBuffer(const DSCBUFFERDESC *desc, IDirectSoundCaptureBuffer **out, tt::IUnknown *outer) override
    {
        if (outer) return DSERR_NOAGGREGATION;
        if (!desc || !out) return DSERR_INVALIDPARAM;
        *out = nullptr;
        if (!mm) return DSERR_UNINITIALIZED;
        if ((desc->dwSize != sizeof(DSCBUFFERDESC) && desc->dwSize != sizeof(DSCBUFFERDESC1)) || !desc->dwBufferBytes || !desc->lpwfxFormat)
            return DSERR_INVALIDPARAM;
        const WAVEFORMATEX *w = desc->lpwfxFormat;
        Fmt f;
        if (parse_format(w, &f) != DS_OK_) return DSERR_BADFORMAT;
        if (desc->dwSize == sizeof(DSCBUFFERDESC) && desc->dwFXCount) return DSERR_FXUNAVAILABLE;   /* no AEC/noise suppression */
        CaptureBuffer *b = new CaptureBuffer();
        b->block = f.block;
        b->len = (desc->dwBufferBytes + f.block - 1) / f.block * f.block;
        b->mem = (BYTE *)calloc(1, b->len);
        b->silence = f.kind == K_U8 ? 0x80 : 0;
        if (b->silence) memset(b->mem, 0x80, b->len);
        b->flags = desc->dwFlags & ~DSCBCAPS_CTRLFX;
        b->wfx = copy_format(w);
        b->event = new_event();
        b->quit = new_event();
        HRESULT hr = mm->Activate(IID_IAudioClient_, 1, nullptr, (void **)&b->client);
        /* WASAPI rejects a header whose nAvgBytesPerSec does not match the layout (E_INVALIDARG, like
         * Windows' engine); DirectSound capture accepts it and so do we: hand WASAPI a completed copy */
        std::vector<BYTE> wf = copy_format(w);
        ((WAVEFORMATEX *)wf.data())->nAvgBytesPerSec = (DWORD)w->nBlockAlign * w->nSamplesPerSec;
        if (hr == S_OK) hr = b->client->Initialize(0, 0x40000 /* EVENTCALLBACK */, 200000, 0, (const WAVEFORMATEX *)wf.data(), nullptr);
        if (hr == S_OK) hr = b->client->SetEventHandle(b->event);
        if (hr == S_OK) hr = b->client->GetService(IID_IAudioCaptureClient_, (void **)&b->cap);
        if (hr != S_OK || !b->mem) { delete b; return DSERR_BADFORMAT; }
        b->thread = start_thread([](void *p) WINAPI -> DWORD { tt_mmcss_scope mmcss("Capture"); ((CaptureBuffer *)p)->run(); return 0; }, b);
        *out = b;
        return DS_OK_;
    }
};

/* ------------------------------------------------------------------ full duplex */

/* the full-duplex object aggregates a DirectSound8 and a DirectSoundCapture object: each keeps its own
 * interface count, IUnknown is the duplex object's for all of them, and they all live while any of
 * these interfaces has references (Wine's Windows-verified duplex.c) */
class FullDuplex final : public IDirectSoundFullDuplex {
    LONG ref_ = 1, ifaces_ = 1;
public:
    TearOff<tt::IUnknown, FullDuplex> unk_{ this };
    DSound *ds = nullptr;
    DSoundCapture *dsc = nullptr;
    ~FullDuplex() { delete ds; delete dsc; }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) delete this; }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&ref_, __ATOMIC_ACQUIRE);
        if (r <= 0) return 0;
        r = __atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) iface_down();
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (ds && (iid == IID_IDirectSound || iid == IID_IDirectSound8)) return ds->QueryInterface(iid, out);
        if (dsc && iid == IID_IDirectSoundCapture) return dsc->QueryInterface(iid, out);
        if (iid == IID_IUnknown) { unk_.AddRef(); *out = &unk_; return S_OK; }
        if (iid == IID_IDirectSoundFullDuplex) { AddRef(); *out = this; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(const GUID *cg, const GUID *rg, const DSCBUFFERDESC *cdesc, const DSBUFFERDESC *rdesc, HWND hwnd,
                              DWORD level, IDirectSoundCaptureBuffer **cbuf, IDirectSoundBuffer **rbuf) override
    {
        if (ds) return DSERR_ALREADYINITIALIZED;
        if (!cdesc || !rdesc || !cbuf || !rbuf) return E_INVALIDARG;
        *cbuf = nullptr; *rbuf = nullptr;
        DSound *r = new DSound(true, this);
        DSoundCapture *c = new DSoundCapture(this);
        IDirectSoundBuffer *rb = nullptr;
        IDirectSoundCaptureBuffer *cb = nullptr;
        HRESULT hr = r->Initialize(rg);
        if (hr == DS_OK_) hr = r->SetCooperativeLevel(hwnd, level);
        if (hr == DS_OK_) hr = c->Initialize(cg);
        if (hr == DS_OK_) hr = c->CreateCaptureBuffer(cdesc, &cb, nullptr);
        if (hr >= 0) hr = r->CreateSoundBuffer(rdesc, &rb, nullptr);
        void *rb8 = nullptr, *cb8 = nullptr;
        if (hr >= 0) hr = rb->QueryInterface(IID_IDirectSoundBuffer8, &rb8);
        if (hr >= 0) hr = cb->QueryInterface(IID_IDirectSoundCaptureBuffer8, &cb8);
        if (rb) rb->Release();
        if (cb) cb->Release();
        if (hr < 0) {
            if (rb8) ((IDirectSoundBuffer *)rb8)->Release();
            if (cb8) ((IDirectSoundCaptureBuffer *)cb8)->Release();
            delete r; delete c;
            return hr;
        }
        ds = r; dsc = c;
        *rbuf = (IDirectSoundBuffer *)rb8;
        *cbuf = (IDirectSoundCaptureBuffer *)cb8;
        return DS_OK_;
    }
};

void duplex_iface_up(FullDuplex *f) { f->iface_up(); }
void duplex_iface_down(FullDuplex *f) { f->iface_down(); }
tt::IUnknown *duplex_unknown(FullDuplex *f) { return &f->unk_; }
HRESULT duplex_qi(FullDuplex *f, const GUID &iid, void **out)
{
    if (iid == IID_IDirectSoundFullDuplex) { f->AddRef(); *out = static_cast<IDirectSoundFullDuplex *>(f); return S_OK; }
    if (iid == IID_IDirectSoundCapture && f->dsc) return f->dsc->QueryInterface(iid, out);
    if ((iid == IID_IDirectSound || iid == IID_IDirectSound8) && f->ds) return f->ds->QueryInterface(iid, out);
    *out = nullptr;
    return E_NOINTERFACE;
}

/* ------------------------------------------------------------------ COM classes */

/* dsound's class factories answer a NULL result pointer with DSERR_INVALIDPARAM (Wine's propset.c) */
template <class T> HRESULT make(T *o, const GUID &iid, void **out)
{
    if (!out) { o->Release(); return E_INVALIDARG; }
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
HRESULT create_ds(const GUID &iid, void **out) { return make(new DSound(false), iid, out); }
HRESULT create_ds8(const GUID &iid, void **out) { return make(new DSound(true), iid, out); }
HRESULT create_dsc(const GUID &iid, void **out) { return make(new DSoundCapture(), iid, out); }
HRESULT create_fd(const GUID &iid, void **out) { return make(new FullDuplex(), iid, out); }

/* ------------------------------------------------------------------ DirectSoundPrivate */

/* CLSID_DirectSoundPrivate's IKsPropertySet (DSPROPSETID_DirectSoundDevice, dsconf.h): device
 * descriptions, the wave device <-> DirectSound GUID mapping and device enumeration. Programs use it
 * to find the DirectSound device of a waveOut/waveIn device and the other way round. Strings handed
 * out in DESCRIPTION_A/W data belong to the property set and stay valid until it is released. */
struct DsDevInfo { GUID guid; int flow; UINT wave_id; std::vector<WCHAR> name, id; };
std::vector<DsDevInfo> ds_devices()
{
    std::vector<DsDevInfo> out;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return out;
    for (int flow = 0; flow < 2; flow++) {
        IMMDeviceCollection_ *c = nullptr;
        UINT n = 0;
        if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) == S_OK && c->GetCount(&n) == S_OK)
            for (UINT i = 0; i < n; i++) {
                IMMDevice_ *d = nullptr;
                if (c->Item(i, &d) != S_OK) continue;
                DsDevInfo e;
                WCHAR *name = nullptr, *id = nullptr;
                if (endpoint_guid(d, &e.guid, &name) && d->GetId(&id) == S_OK) {
                    e.flow = flow; e.wave_id = i;   /* winmm numbers its devices in the same order */
                    const WCHAR *nm = name ? name : (const WCHAR *)u"";
                    e.name.assign(nm, nm + tt_wcslen(nm) + 1);
                    e.id.assign(id, id + tt_wcslen(id) + 1);
                    out.push_back(std::move(e));
                }
                tt_heap_free(name);
                tt_heap_free(id);
                d->Release();
            }
        if (c) c->Release();
    }
    en->Release();
    return out;
}

TT_GUID(CLSID_DirectSoundPrivate, 0x11AB3EC0, 0x25EC, 0x11D1, 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
TT_GUID(DSPROPSETID_DirectSoundDevice, 0x84624F82, 0x25EC, 0x11D1, 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
constexpr HRESULT E_PROP_ID_UNSUPPORTED_ = (HRESULT)0x80070490;
struct WaveMapA { char *DeviceName; int DataFlow; GUID DeviceId; };
struct WaveMapW { WCHAR *DeviceName; int DataFlow; GUID DeviceId; };
struct Desc1 { GUID DeviceId; char DescriptionA[0x100]; WCHAR DescriptionW[0x100]; char ModuleA[260]; WCHAR ModuleW[260]; int Type, DataFlow; ULONG WaveDeviceId, Devnode; };
struct DescA { int Type, DataFlow; GUID DeviceId; char *Description, *Module, *Interface; ULONG WaveDeviceId; };
struct DescW { int Type, DataFlow; GUID DeviceId; WCHAR *Description, *Module, *Interface; ULONG WaveDeviceId; };
struct EnumData { void *Callback; void *Context; };
enum { DSDEV_TYPE_WDM = 2 };

class PrivateProps final : public tt::Com<PrivateProps, IKsPropertySet> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::vector<WCHAR>> wkeep_;
    std::vector<std::vector<char>> akeep_;
    /* a string the property set keeps: the same text is handed out once, so a program that asks
     * again and again does not grow the set (lock_ held) */
    template <class C> static C *keep(std::vector<std::vector<C>> &store, std::vector<C> &&v)
    {
        for (std::vector<C> &k : store) if (k == v) return k.data();
        store.push_back(std::move(v));
        return store.back().data();
    }
    /* the device interface path Windows reports: \\?\SWD#MMDEVAPI#<endpoint id>#{render/capture interface class} */
    static std::vector<WCHAR> interface_path(const DsDevInfo &d)
    {
        std::string s = "\\\\?\\SWD#MMDEVAPI#" + std::string(tt::U8(d.id.data()).c_str()) +
                        (d.flow ? "#{2eef81be-33fa-4800-9670-1cd474972c3f}" : "#{e6327cad-dcec-4949-ae8a-991e976a79d2}");
        std::vector<WCHAR> w;
        for (char ch : s) w.push_back((WCHAR)(unsigned char)ch);
        w.push_back(0);
        return w;
    }
    static std::vector<char> narrow(const std::vector<WCHAR> &w)
    {
        int n = k32().WideCharToMultiByte(0 /* CP_ACP */, 0, w.data(), -1, nullptr, 0, nullptr, nullptr);
        std::vector<char> a(n > 0 ? n : 1, 0);
        if (n > 0) k32().WideCharToMultiByte(0, 0, w.data(), -1, a.data(), n, nullptr, nullptr);
        return a;
    }
    /* the device a DESCRIPTION asks about: a GUID or a DSDEVID_* alias (GUID_NULL: the default playback device) */
    static bool lookup(const GUID &want, DsDevInfo *out)
    {
        GUID g = want;
        for (int flow = 0; flow < 2; flow++) {
            IMMDevice_ *d = nullptr;
            GUID r;
            if (find_endpoint(flow, &want, &d, &r) == DS_OK_) { d->Release(); g = r; break; }
        }
        for (DsDevInfo &e : ds_devices()) if (e.guid == g) { *out = e; return true; }
        return false;
    }
    void fill_w(const DsDevInfo &d, DescW *w, bool store)
    {
        std::vector<WCHAR> iface = interface_path(d);
        w->Type = DSDEV_TYPE_WDM; w->DataFlow = d.flow; w->DeviceId = d.guid; w->WaveDeviceId = d.wave_id;
        if (store) {
            tt::ScopedLock l(lock_);
            w->Description = keep(wkeep_, std::vector<WCHAR>(d.name));
            w->Module = keep(wkeep_, std::vector<WCHAR>(d.id));
            w->Interface = keep(wkeep_, std::move(iface));
        }
    }
    void fill_a(const DsDevInfo &d, DescA *a)
    {
        a->Type = DSDEV_TYPE_WDM; a->DataFlow = d.flow; a->DeviceId = d.guid; a->WaveDeviceId = d.wave_id;
        tt::ScopedLock l(lock_);
        a->Description = keep(akeep_, narrow(d.name));
        a->Module = keep(akeep_, narrow(d.id));
        a->Interface = keep(akeep_, narrow(interface_path(d)));
    }
    static void fill_1(const DsDevInfo &d, Desc1 *o)
    {
        memset(o, 0, sizeof *o);
        o->DeviceId = d.guid; o->Type = DSDEV_TYPE_WDM; o->DataFlow = d.flow; o->WaveDeviceId = o->Devnode = d.wave_id;
        for (size_t i = 0; i + 1 < 0x100 && d.name[i]; i++) o->DescriptionW[i] = d.name[i];
        for (size_t i = 0; i + 1 < 260 && d.id[i]; i++) o->ModuleW[i] = d.id[i];
        k32().WideCharToMultiByte(0, 0, o->DescriptionW, -1, o->DescriptionA, sizeof o->DescriptionA - 1, nullptr, nullptr);
        k32().WideCharToMultiByte(0, 0, o->ModuleW, -1, o->ModuleA, sizeof o->ModuleA - 1, nullptr, nullptr);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IKsPropertySet }); }
    HRESULT WINAPI QuerySupport(const GUID &set, ULONG id, ULONG *support) override
    {
        if (!support) return E_POINTER;
        if (set != DSPROPSETID_DirectSoundDevice || id < 1 || id > 8) return E_PROP_ID_UNSUPPORTED_;
        *support = 1;   /* KSPROPERTY_SUPPORT_GET: read only */
        return S_OK;
    }
    HRESULT WINAPI Set(const GUID &set, ULONG id, void *, ULONG, void *, ULONG) override
    {
        (void)set; (void)id;
        return E_PROP_ID_UNSUPPORTED_;
    }
    HRESULT WINAPI Get(const GUID &set, ULONG id, void *inst, ULONG ninst, void *data, ULONG ndata, ULONG *ret) override
    {
        (void)inst; (void)ninst;
        if (set != DSPROPSETID_DirectSoundDevice || id < 1 || id > 8) return E_PROP_ID_UNSUPPORTED_;
        static const ULONG sizes[9] = { 0, sizeof(WaveMapA), sizeof(Desc1), sizeof(EnumData), sizeof(WaveMapW), sizeof(DescA), sizeof(DescW),
                                        sizeof(EnumData), sizeof(EnumData) };
        if (ret) *ret = sizes[id];
        if (!data || ndata < sizes[id]) return E_INVALIDARG;
        switch (id) {
        case 1: case 4: {   /* WAVEDEVICEMAPPING_A/W: a wave device's name -> its DirectSound GUID */
            int flow = id == 1 ? ((WaveMapA *)data)->DataFlow : ((WaveMapW *)data)->DataFlow;
            std::vector<WCHAR> name;
            if (id == 1) {
                const char *a = ((WaveMapA *)data)->DeviceName;
                if (!a) return DSERR_INVALIDPARAM;
                int n = k32().MultiByteToWideChar(0, 0, a, -1, nullptr, 0);
                name.resize(n > 0 ? n : 1);
                if (n > 0) k32().MultiByteToWideChar(0, 0, a, -1, name.data(), n);
            } else {
                const WCHAR *w = ((WaveMapW *)data)->DeviceName;
                if (!w) return DSERR_INVALIDPARAM;
                name.assign(w, w + tt_wcslen(w) + 1);
            }
            if (flow != 0 && flow != 1) return DSERR_INVALIDPARAM;
            for (DsDevInfo &e : ds_devices()) {
                if (e.flow != flow) continue;
                size_t len = tt_wcslen(name.data()), full = tt_wcslen(e.name.data());
                /* the full name, or the 31 characters waveOutGetDevCaps reports */
                bool same = (len == full || (len == 31 && full > 31)) && !memcmp(name.data(), e.name.data(), len * sizeof(WCHAR));
                if (!same) continue;
                if (id == 1) ((WaveMapA *)data)->DeviceId = e.guid; else ((WaveMapW *)data)->DeviceId = e.guid;
                return S_OK;
            }
            return DSERR_INVALIDPARAM;
        }
        case 2: case 5: case 6: {   /* DESCRIPTION_1/A/W */
            DsDevInfo d;
            if (!lookup(*(const GUID *)(id == 2 ? (BYTE *)data : (BYTE *)data + 8), &d)) return E_PROP_ID_UNSUPPORTED_;
            if (id == 2) fill_1(d, (Desc1 *)data);
            else if (id == 5) fill_a(d, (DescA *)data);
            else fill_w(d, (DescW *)data, true);
            return S_OK;
        }
        default: {   /* ENUMERATE_1/A/W: render devices, then capture devices, until the callback says stop */
            EnumData *e = (EnumData *)data;
            if (!e->Callback) return E_INVALIDARG;
            for (DsDevInfo &d : ds_devices()) {
                BOOL go;
                if (id == 3) { Desc1 o; fill_1(d, &o); go = ((BOOL (WINAPI *)(Desc1 *, void *))e->Callback)(&o, e->Context); }
                else if (id == 7) {
                    DescA o; std::vector<char> nm = narrow(d.name), md = narrow(d.id), ifc = narrow(interface_path(d));
                    o.Type = DSDEV_TYPE_WDM; o.DataFlow = d.flow; o.DeviceId = d.guid; o.WaveDeviceId = d.wave_id;
                    o.Description = nm.data(); o.Module = md.data(); o.Interface = ifc.data();
                    go = ((BOOL (WINAPI *)(DescA *, void *))e->Callback)(&o, e->Context);
                } else {
                    DescW o; std::vector<WCHAR> ifc = interface_path(d);
                    fill_w(d, &o, false);
                    o.Description = d.name.data(); o.Module = d.id.data(); o.Interface = ifc.data();
                    go = ((BOOL (WINAPI *)(DescW *, void *))e->Callback)(&o, e->Context);
                }
                if (!go) break;
            }
            return S_OK;
        }
        }
    }
};
HRESULT create_priv(const GUID &iid, void **out) { return make(new PrivateProps(), iid, out); }

/* CLSID_DirectSoundPrivate is not registered: only dsound's DllGetClassObject hands out its factory,
 * CoCreateInstance says REGDB_E_CLASSNOTREG (Wine's Windows-verified dsound.c/dsound8.c) */
class PrivFactory final : public tt::Com<PrivFactory, IClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (outer) { *out = nullptr; return CLASS_E_NOAGGREGATION; }
        return create_priv(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
HRESULT priv_class_object(const GUID &iid, void **out)
{
    PrivFactory *f = new PrivFactory();
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

/* ------------------------------------------------------------------ the standard effects */

TT_GUID(GUID_DSFX_STANDARD_GARGLE, 0xDAFD8210, 0x5711, 0x4B91, 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF);
TT_GUID(GUID_DSFX_STANDARD_CHORUS, 0xEFE6629C, 0x81F7, 0x4281, 0xBD, 0x91, 0xC9, 0xD6, 0x04, 0xA9, 0x5A, 0xF6);
TT_GUID(GUID_DSFX_STANDARD_FLANGER, 0xEFCA3D92, 0xDFD8, 0x4672, 0xA6, 0x03, 0x74, 0x20, 0x89, 0x4B, 0xAD, 0x98);
TT_GUID(GUID_DSFX_STANDARD_ECHO, 0xEF3E932C, 0xD40B, 0x4F51, 0x8C, 0xCF, 0x3F, 0x98, 0xF1, 0xB2, 0x9D, 0x5D);
TT_GUID(GUID_DSFX_STANDARD_DISTORTION, 0xEF114C90, 0xCD1D, 0x484E, 0x96, 0xE5, 0x09, 0xCF, 0xAF, 0x91, 0x2A, 0x21);
TT_GUID(GUID_DSFX_STANDARD_COMPRESSOR, 0xEF011F79, 0x4000, 0x406D, 0x87, 0xAF, 0xBF, 0xFB, 0x3F, 0xC3, 0x9D, 0x57);
TT_GUID(GUID_DSFX_STANDARD_PARAMEQ, 0x120CED89, 0x3BF4, 0x4173, 0xA1, 0x32, 0x3C, 0xB4, 0x06, 0xCF, 0x32, 0x31);
TT_GUID(GUID_DSFX_STANDARD_I3DL2REVERB, 0xEF985E71, 0xD5C7, 0x42D4, 0xBA, 0x4D, 0x2D, 0x07, 0x3E, 0x2E, 0x96, 0xF4);
TT_GUID(GUID_DSFX_WAVES_REVERB, 0x87FC0268, 0x9A55, 0x4360, 0x95, 0xAA, 0x00, 0x4A, 0x1D, 0x9D, 0xE2, 0x6C);
TT_GUID(IID_IDirectSoundFXGargle, 0xD616F352, 0xD622, 0x11CE, 0xAA, 0xC5, 0x00, 0x20, 0xAF, 0x0B, 0x99, 0xA3);
TT_GUID(IID_IDirectSoundFXChorus, 0x880842E3, 0x145F, 0x43E6, 0xA9, 0x34, 0xA7, 0x18, 0x06, 0xE5, 0x05, 0x47);
TT_GUID(IID_IDirectSoundFXFlanger, 0x903E9878, 0x2C92, 0x4072, 0x9B, 0x2C, 0xEA, 0x68, 0xF5, 0x39, 0x67, 0x83);
TT_GUID(IID_IDirectSoundFXEcho, 0x8BD28EDF, 0x50DB, 0x4E92, 0xA2, 0xBD, 0x44, 0x54, 0x88, 0xD1, 0xED, 0x42);
TT_GUID(IID_IDirectSoundFXDistortion, 0x8ECF4326, 0x455F, 0x4D8B, 0xBD, 0xA9, 0x8D, 0x5D, 0x3E, 0x9E, 0x3E, 0x0B);
TT_GUID(IID_IDirectSoundFXCompressor, 0x4BBD1154, 0x62F6, 0x4E2C, 0xA1, 0x5C, 0xD3, 0xB6, 0xC4, 0x17, 0xF7, 0xA0);
TT_GUID(IID_IDirectSoundFXParamEq, 0xC03CA9FE, 0xFE90, 0x4204, 0x80, 0x78, 0x82, 0x33, 0x4C, 0xD1, 0x77, 0xDA);
TT_GUID(IID_IDirectSoundFXI3DL2Reverb, 0x4B166A6A, 0x0D66, 0x43F3, 0x80, 0xE3, 0xEE, 0x62, 0x80, 0xDE, 0xE1, 0xA4);
TT_GUID(IID_IDirectSoundFXWavesReverb, 0x46858C3A, 0x0DC6, 0x45E3, 0xB7, 0x60, 0xD4, 0xEE, 0xF1, 0x6C, 0xB3, 0x25);

constexpr float PI_F = 3.14159265358979f;
inline bool in(float v, float lo, float hi) { return v >= lo && v <= hi; }   /* false for NaN */
inline float db_gain(float db) { return powf(10.0f, db / 20.0f); }

/* RBJ biquads, transposed direct form II, per channel */
struct Biquad {
    float b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0, z1[MAX_CH] = {}, z2[MAX_CH] = {};
    void peaking(float rate, float f, float octaves, float gain_db)
    {
        float A = powf(10.0f, gain_db / 40.0f), w = 2 * PI_F * f / rate, s = sinf(w);
        float alpha = s * sinhf(logf(2.0f) / 2 * octaves * w / s);
        float a0 = 1 + alpha / A;
        b0 = (1 + alpha * A) / a0; b1 = -2 * cosf(w) / a0; b2 = (1 - alpha * A) / a0; a1 = b1; a2 = (1 - alpha / A) / a0;
    }
    void bandpass(float rate, float f, float q)   /* 0 dB peak gain */
    {
        float w = 2 * PI_F * f / rate, alpha = sinf(w) / (2 * q), a0 = 1 + alpha;
        b0 = alpha / a0; b1 = 0; b2 = -alpha / a0; a1 = -2 * cosf(w) / a0; a2 = (1 - alpha) / a0;
    }
    inline float run(float x, unsigned c)
    {
        float y = b0 * x + z1[c];
        z1[c] = b1 * x - a1 * y + z2[c];
        z2[c] = b2 * x - a2 * y;
        return y;
    }
};
/* a delay line per channel, sized once in configure() */
struct Delay {
    std::vector<float> buf;
    unsigned len = 1, pos = 0, ch = 1;
    void init(unsigned frames, unsigned c) { len = frames < 2 ? 2 : frames; ch = c; buf.assign((size_t)len * ch, 0.0f); pos = 0; }
    inline float tap(float d, unsigned c) const   /* d samples back (fractional), linear interpolation */
    {
        if (d < 1) d = 1;
        if (d > len - 2) d = (float)(len - 2);
        unsigned di = (unsigned)d;
        float fr = d - di;
        unsigned i0 = (pos + len - di) % len, i1 = (i0 + len - 1) % len;
        return buf[(size_t)i0 * ch + c] * (1 - fr) + buf[(size_t)i1 * ch + c] * fr;
    }
    inline void put(float v, unsigned c) { buf[(size_t)pos * ch + c] = v; }
    inline void advance() { if (++pos == len) pos = 0; }
};

struct GargleCore final : FxCore {
    DSFXGargle p = { 20, 0 };
    double phase = 0;
    static bool valid(const DSFXGargle &q) { return q.dwRateHz >= 1 && q.dwRateHz <= 1000 && q.dwWaveShape <= 1; }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; }
    void update() {}
    void process(float *buf, UINT32 frames) override
    {
        double inc = (double)p.dwRateHz / rate;
        for (UINT32 i = 0; i < frames; i++) {
            float m = p.dwWaveShape ? (phase < 0.5 ? 1.0f : 0.0f) : (float)(phase < 0.5 ? 2 * phase : 2 - 2 * phase);
            for (unsigned c = 0; c < ch; c++) buf[i * ch + c] *= m;
            phase += inc;
            if (phase >= 1) phase -= 1;
        }
    }
};

/* chorus and flanger: a delay modulated by a low-frequency oscillator, with feedback */
template <bool Flanger> struct ModCore final : FxCore {
    DSFXChorus p = Flanger ? DSFXChorus{ 50, 100, -50, 0.25f, 1, 2, 2 } : DSFXChorus{ 50, 10, 25, 1.1f, 1, 16, 3 };
    Delay d;
    double phase = 0;
    static bool valid(const DSFXChorus &q)
    {
        return in(q.fWetDryMix, 0, 100) && in(q.fDepth, 0, 100) && in(q.fFeedback, -99, 99) && in(q.fFrequency, 0, 10) &&
               q.lWaveform >= 0 && q.lWaveform <= 1 && in(q.fDelay, 0, Flanger ? 4 : 20) && q.lPhase >= 0 && q.lPhase <= 4;
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; d.init(r * (Flanger ? 10 : 45) / 1000 + 4, c); }
    void update() {}
    void process(float *buf, UINT32 frames) override
    {
        float mix = p.fWetDryMix / 100, fb = p.fFeedback / 100, base = p.fDelay * rate / 1000, depth = p.fDepth / 100;
        double inc = p.fFrequency / rate, off = (p.lPhase - 2) * 0.25;   /* -180 .. +180 degrees between the channels */
        for (UINT32 i = 0; i < frames; i++) {
            for (unsigned c = 0; c < ch; c++) {
                double ph = phase + (c & 1 ? off : 0);
                ph -= floor(ph);
                float lfo = p.lWaveform ? sinf(2 * PI_F * (float)ph) : (float)(ph < 0.5 ? 4 * ph - 1 : 3 - 4 * ph);
                float x = buf[i * ch + c], wet = d.tap(base * (1 + 0.5f * depth * lfo) + 1, c);
                d.put(x + fb * wet, c);
                buf[i * ch + c] = x * (1 - mix) + wet * mix;
            }
            d.advance();
            phase += inc;
            if (phase >= 1) phase -= 1;
        }
    }
};

struct EchoCore final : FxCore {
    DSFXEcho p = { 50, 50, 500, 500, 0 };
    Delay d;
    static bool valid(const DSFXEcho &q)
    {
        return in(q.fWetDryMix, 0, 100) && in(q.fFeedback, 0, 100) && in(q.fLeftDelay, 1, 2000) && in(q.fRightDelay, 1, 2000) &&
               q.lPanDelay >= 0 && q.lPanDelay <= 1;
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; d.init(r * 2 + 4, c); }
    void update() {}
    void process(float *buf, UINT32 frames) override
    {
        float mix = p.fWetDryMix / 100, fb = p.fFeedback / 100;
        float dl = p.fLeftDelay * rate / 1000, dr = p.fRightDelay * rate / 1000;
        for (UINT32 i = 0; i < frames; i++) {
            float wet[MAX_CH];
            for (unsigned c = 0; c < ch; c++) wet[c] = d.tap(c & 1 ? dr : dl, c);
            for (unsigned c = 0; c < ch; c++) {
                float x = buf[i * ch + c];
                /* pan delay: the echoes alternate between the channels */
                float back = p.lPanDelay && ch >= 2 ? wet[c ^ 1] : wet[c];
                d.put(x + fb * back, c);
                buf[i * ch + c] = x * (1 - mix) + wet[c] * mix;
            }
            d.advance();
        }
    }
};

struct DistortionCore final : FxCore {
    DSFXDistortion p = { -18, 15, 2400, 2400, 8000 };
    Biquad post;
    float lp[MAX_CH] = {}, lpk = 1, drive = 1, norm = 1, gain = 1;
    static bool valid(const DSFXDistortion &q)
    {
        return in(q.fGain, -60, 0) && in(q.fEdge, 0, 100) && in(q.fPostEQCenterFrequency, 100, 8000) && in(q.fPostEQBandwidth, 100, 8000) &&
               in(q.fPreLowpassCutoff, 100, 8000);
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; update(); }
    void update()
    {
        float nyq = rate * 0.45f;
        lpk = 1 - expf(-2 * PI_F * (p.fPreLowpassCutoff < nyq ? p.fPreLowpassCutoff : nyq) / rate);
        drive = 1 + p.fEdge * 0.3f;
        norm = 1 / tanhf(drive);
        float fc = p.fPostEQCenterFrequency < nyq ? p.fPostEQCenterFrequency : nyq;
        post.bandpass((float)rate, fc, fc / p.fPostEQBandwidth);
        gain = db_gain(p.fGain);
    }
    void process(float *buf, UINT32 frames) override
    {
        for (UINT32 i = 0; i < frames; i++)
            for (unsigned c = 0; c < ch; c++) {
                float &x = buf[i * ch + c];
                lp[c] += lpk * (x - lp[c]);
                x = gain * post.run(tanhf(drive * lp[c]) * norm, c);
            }
    }
};

struct CompressorCore final : FxCore {
    DSFXCompressor p = { 0, 10, 200, -20, 3, 4 };
    Delay pre;
    float env = 0, att = 0, rel = 0, makeup = 1;
    static bool valid(const DSFXCompressor &q)
    {
        return in(q.fGain, -60, 60) && in(q.fAttack, 0.01f, 500) && in(q.fRelease, 50, 3000) && in(q.fThreshold, -60, 0) &&
               in(q.fRatio, 1, 100) && in(q.fPredelay, 0, 4);
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; pre.init(r * 5 / 1000 + 4, c); update(); }
    void update()
    {
        att = expf(-1000.0f / (p.fAttack * rate));
        rel = expf(-1000.0f / (p.fRelease * rate));
        makeup = db_gain(p.fGain);
    }
    void process(float *buf, UINT32 frames) override
    {
        float dly = p.fPredelay * rate / 1000;
        for (UINT32 i = 0; i < frames; i++) {
            float peak = 0;
            for (unsigned c = 0; c < ch; c++) { float a = fabsf(buf[i * ch + c]); if (a > peak) peak = a; }
            env = peak > env ? att * env + (1 - att) * peak : rel * env + (1 - rel) * peak;
            float lvl = 20 * log10f(env + 1e-9f), g = 0;
            if (lvl > p.fThreshold) g = (p.fThreshold + (lvl - p.fThreshold) / p.fRatio) - lvl;
            float k = db_gain(g) * makeup;
            for (unsigned c = 0; c < ch; c++) {   /* the gain follows the side chain; the audio lags by the predelay */
                float x = buf[i * ch + c];
                pre.put(x, c);
                buf[i * ch + c] = (dly >= 1 ? pre.tap(dly, c) : x) * k;
            }
            pre.advance();
        }
    }
};

struct ParamEqCore final : FxCore {
    DSFXParamEq p = { 8000, 12, 0 };
    Biquad bq;
    static bool valid(const DSFXParamEq &q) { return in(q.fCenter, 80, 16000) && in(q.fBandwidth, 1, 36) && in(q.fGain, -15, 15); }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; update(); }
    void update()
    {
        float f = p.fCenter, lim = rate / 3.0f;   /* the center is limited to a third of the rate, like the DMO */
        bq.peaking((float)rate, f < lim ? f : lim, p.fBandwidth / 12.0f, p.fGain);
    }
    void process(float *buf, UINT32 frames) override
    {
        if (p.fGain == 0) return;
        for (UINT32 i = 0; i < frames; i++) for (unsigned c = 0; c < ch; c++) buf[i * ch + c] = bq.run(buf[i * ch + c], c);
    }
};

/* a Schroeder/Moorer reverberator: parallel damped combs into series all-passes, per channel with
 * a stereo spread; the decay time sets the comb feedback, the HF ratio the damping */
struct ReverbTank {
    static constexpr unsigned NC = 8, NA = 4;
    Delay comb[NC], ap[NA];
    float g[NC] = {}, damp = 0, apg = 0.5f, lpz[NC][MAX_CH] = {};
    unsigned clen[NC] = {}, alen[NA] = {}, ch = 1;
    void init(unsigned rate, unsigned c, float density)
    {
        static const unsigned cbase[NC] = { 1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617 }, abase[NA] = { 556, 441, 341, 225 };
        ch = c;
        float sc = rate / 44100.0f * (0.6f + 0.4f * density);
        for (unsigned i = 0; i < NC; i++) { clen[i] = (unsigned)(cbase[i] * sc) + 1; comb[i].init(clen[i] + 32, c); }
        for (unsigned i = 0; i < NA; i++) { alen[i] = (unsigned)(abase[i] * rate / 44100.0f) + 1; ap[i].init(alen[i] + 32, c); }
    }
    void set(unsigned rate, float rt_s, float hf_ratio, float diffusion)
    {
        if (rt_s < 0.001f) rt_s = 0.001f;
        for (unsigned i = 0; i < NC; i++) g[i] = powf(10.0f, -3.0f * clen[i] / (rt_s * rate));
        float r = hf_ratio >= 1 ? 1.0f : powf(10.0f, -3.0f * clen[0] / (rt_s * rate) * (1 / hf_ratio - 1));   /* HF loop gain / LF loop gain */
        damp = (1 - r) / (1 + r);
        apg = 0.3f + 0.4f * diffusion;
    }
    inline float run(float x, unsigned c)
    {
        float o = 0;
        unsigned sp = c & 1 ? 23 : 0;   /* stereo spread */
        for (unsigned i = 0; i < NC; i++) {
            float y = comb[i].tap((float)(clen[i] + sp), c);
            lpz[i][c] = y * (1 - damp) + lpz[i][c] * damp;
            comb[i].put(x + g[i] * lpz[i][c], c);
            o += y;
        }
        o *= 1.0f / NC;
        for (unsigned i = 0; i < NA; i++) {
            float b = ap[i].tap((float)(alen[i] + sp), c);
            ap[i].put(o + apg * b, c);
            o = b - apg * (o + apg * b);
        }
        return o;
    }
    void advance() { for (auto &d : comb) d.advance(); for (auto &d : ap) d.advance(); }
};

struct WavesCore final : FxCore {
    DSFXWavesReverb p = { 0, 0, 1000, 0.001f };
    ReverbTank t;
    float ing = 1, mix = 1;
    static bool valid(const DSFXWavesReverb &q)
    {
        return in(q.fInGain, -96, 0) && in(q.fReverbMix, -96, 0) && in(q.fReverbTime, 0.001f, 3000) && in(q.fHighFreqRTRatio, 0.001f, 0.999f);
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; t.init(r, c, 1); update(); }
    void update() { t.set(rate, p.fReverbTime / 1000, p.fHighFreqRTRatio, 1); ing = db_gain(p.fInGain); mix = db_gain(p.fReverbMix); }
    void process(float *buf, UINT32 frames) override
    {
        for (UINT32 i = 0; i < frames; i++) {
            for (unsigned c = 0; c < ch; c++) { float x = buf[i * ch + c] * ing; buf[i * ch + c] = x + mix * t.run(x, c); }
            t.advance();
        }
    }
};

const DSFXI3DL2Reverb i3dl2_presets[] = {
#define P(r, rh, rf, dt, dh, rl, rd, rv, vd, di, de, hf) { r, rh, rf, dt, dh, rl, rd, rv, vd, di, de, hf }
    P(-1000, -100, 0.0f, 1.49f, 0.83f, -2602, 0.007f, 200, 0.011f, 100.0f, 100.0f, 5000.0f),      /* default */
    P(-1000, -100, 0.0f, 1.49f, 0.83f, -2602, 0.007f, 200, 0.011f, 100.0f, 100.0f, 5000.0f),      /* generic */
    P(-1000, -6000, 0.0f, 0.17f, 0.10f, -1204, 0.001f, 207, 0.002f, 100.0f, 100.0f, 5000.0f),     /* padded cell */
    P(-1000, -454, 0.0f, 0.40f, 0.83f, -1646, 0.002f, 53, 0.003f, 100.0f, 100.0f, 5000.0f),       /* room */
    P(-1000, -1200, 0.0f, 1.49f, 0.54f, -370, 0.007f, 1030, 0.011f, 100.0f, 60.0f, 5000.0f),      /* bathroom */
    P(-1000, -6000, 0.0f, 0.50f, 0.10f, -1376, 0.003f, -1104, 0.004f, 100.0f, 100.0f, 5000.0f),   /* living room */
    P(-1000, -300, 0.0f, 2.31f, 0.64f, -711, 0.012f, 83, 0.017f, 100.0f, 100.0f, 5000.0f),        /* stone room */
    P(-1000, -476, 0.0f, 4.32f, 0.59f, -789, 0.020f, -289, 0.030f, 100.0f, 100.0f, 5000.0f),      /* auditorium */
    P(-1000, -500, 0.0f, 3.92f, 0.70f, -1230, 0.020f, -2, 0.029f, 100.0f, 100.0f, 5000.0f),       /* concert hall */
    P(-1000, 0, 0.0f, 2.91f, 1.30f, -602, 0.015f, -302, 0.022f, 100.0f, 100.0f, 5000.0f),         /* cave */
    P(-1000, -698, 0.0f, 7.24f, 0.33f, -1166, 0.020f, 16, 0.030f, 100.0f, 100.0f, 5000.0f),       /* arena */
    P(-1000, -1000, 0.0f, 10.05f, 0.23f, -602, 0.020f, 198, 0.030f, 100.0f, 100.0f, 5000.0f),     /* hangar */
    P(-1000, -4000, 0.0f, 0.30f, 0.10f, -1831, 0.002f, -1630, 0.030f, 100.0f, 100.0f, 5000.0f),   /* carpeted hallway */
    P(-1000, -300, 0.0f, 1.49f, 0.59f, -1219, 0.007f, 441, 0.011f, 100.0f, 100.0f, 5000.0f),      /* hallway */
    P(-1000, -237, 0.0f, 2.70f, 0.79f, -1214, 0.013f, 395, 0.020f, 100.0f, 100.0f, 5000.0f),      /* stone corridor */
    P(-1000, -270, 0.0f, 1.49f, 0.86f, -1204, 0.007f, -4, 0.011f, 100.0f, 100.0f, 5000.0f),       /* alley */
    P(-1000, -3300, 0.0f, 1.49f, 0.54f, -2560, 0.162f, -613, 0.088f, 79.0f, 100.0f, 5000.0f),     /* forest */
    P(-1000, -800, 0.0f, 1.49f, 0.67f, -2273, 0.007f, 2217, 0.011f, 50.0f, 100.0f, 5000.0f),      /* city */
    P(-1000, -2500, 0.0f, 1.49f, 0.21f, -2780, 0.300f, -2014, 0.100f, 27.0f, 100.0f, 5000.0f),    /* mountains */
    P(-1000, -1000, 0.0f, 1.49f, 0.83f, -10000, 0.061f, 500, 0.025f, 100.0f, 100.0f, 5000.0f),    /* quarry */
    P(-1000, -2000, 0.0f, 1.49f, 0.50f, -2466, 0.179f, -2514, 0.100f, 21.0f, 100.0f, 5000.0f),    /* plain */
    P(-1000, 0, 0.0f, 1.65f, 1.50f, -1363, 0.008f, -1153, 0.012f, 100.0f, 100.0f, 5000.0f),       /* parking lot */
    P(-1000, -1000, 0.0f, 2.81f, 0.14f, 429, 0.014f, 648, 0.011f, 80.0f, 60.0f, 5000.0f),         /* sewer pipe */
    P(-1000, -4000, 0.0f, 1.49f, 0.10f, -449, 0.007f, 1700, 0.011f, 100.0f, 100.0f, 5000.0f),     /* underwater */
    P(-1000, -600, 0.0f, 1.10f, 0.83f, -400, 0.005f, 500, 0.010f, 100.0f, 100.0f, 5000.0f),       /* small room */
    P(-1000, -600, 0.0f, 1.30f, 0.83f, -1000, 0.010f, -200, 0.020f, 100.0f, 100.0f, 5000.0f),     /* medium room */
    P(-1000, -600, 0.0f, 1.50f, 0.83f, -1600, 0.020f, -1000, 0.040f, 100.0f, 100.0f, 5000.0f),    /* large room */
    P(-1000, -600, 0.0f, 1.80f, 0.70f, -1300, 0.015f, -800, 0.030f, 100.0f, 100.0f, 5000.0f),     /* medium hall */
    P(-1000, -600, 0.0f, 1.80f, 0.70f, -2000, 0.030f, -1400, 0.060f, 100.0f, 100.0f, 5000.0f),    /* large hall */
    P(-1000, -200, 0.0f, 1.30f, 0.90f, 0, 0.002f, 0, 0.010f, 100.0f, 75.0f, 5000.0f),             /* plate */
#undef P
};

/* I3DL2: early reflections (a tapped delay) and late reverberation, both after their delays, at
 * the room level, with the room's high-frequency attenuation; the dry signal passes unchanged */
struct I3DL2Core final : FxCore {
    DSFXI3DL2Reverb p = i3dl2_presets[0];
    LONG quality = 2;
    DWORD preset = 0;
    ReverbTank t;
    Delay pre;
    float room = 1, refl = 1, rev = 1, hfk = 1, hfz[MAX_CH] = {};
    static bool valid(const DSFXI3DL2Reverb &q)
    {
        return q.lRoom >= -10000 && q.lRoom <= 0 && q.lRoomHF >= -10000 && q.lRoomHF <= 0 && in(q.flRoomRolloffFactor, 0, 10) &&
               in(q.flDecayTime, 0.1f, 20) && in(q.flDecayHFRatio, 0.1f, 2) && q.lReflections >= -10000 && q.lReflections <= 1000 &&
               in(q.flReflectionsDelay, 0, 0.3f) && q.lReverb >= -10000 && q.lReverb <= 2000 && in(q.flReverbDelay, 0, 0.1f) &&
               in(q.flDiffusion, 0, 100) && in(q.flDensity, 0, 100) && in(q.flHFReference, 20, 20000);
    }
    void configure(unsigned r, unsigned c) override { rate = r; ch = c; t.init(r, c, p.flDensity / 100); pre.init(r * 41 / 100 + 8, c); update(); }
    void update()
    {
        t.set(rate, p.flDecayTime, p.flDecayHFRatio, p.flDiffusion / 100);
        room = powf(10.0f, p.lRoom / 2000.0f);
        refl = powf(10.0f, p.lReflections / 2000.0f);
        rev = powf(10.0f, p.lReverb / 2000.0f);
        /* room HF: a one-pole low-pass whose gain at the reference frequency is lRoomHF */
        float ghf = powf(10.0f, p.lRoomHF / 2000.0f), w = 2 * PI_F * (p.flHFReference < rate * 0.45f ? p.flHFReference : rate * 0.45f) / rate;
        if (ghf >= 0.999f) hfk = 1;
        else {   /* y += k (x - y): |H(w)|^2 = k^2 / (1 - 2 a cos w + a^2) with a = 1 - k; solved for |H| = ghf */
            float cw = cosf(w), g2 = ghf * ghf, A = 1 - g2, B = 2 - 2 * g2 * cw, disc = B * B - 4 * A * A;
            float a = (B - sqrtf(disc > 0 ? disc : 0)) / (2 * A);
            hfk = 1 - a;
            if (hfk > 1) hfk = 1;
            if (hfk < 0.001f) hfk = 0.001f;
        }
    }
    void process(float *buf, UINT32 frames) override
    {
        static const float taps[4][2] = { { 0.0f, 1.0f }, { 0.31f, 0.7f }, { 0.57f, 0.5f }, { 0.89f, 0.35f } };   /* offsets in reflections-delay units */
        float rd = p.flReflectionsDelay * rate, vd = (p.flReflectionsDelay + p.flReverbDelay) * rate;
        for (UINT32 i = 0; i < frames; i++) {
            for (unsigned c = 0; c < ch; c++) {
                float x = buf[i * ch + c];
                pre.put(x, c);
                float e = 0;
                for (auto &tp : taps) e += tp[1] * pre.tap(rd * (1 + tp[0]) + 1 + (c & 1) * 7, c);
                float late = t.run(pre.tap(vd + 1, c), c);
                float wet = room * (refl * e * 0.4f + rev * late);
                hfz[c] += hfk * (wet - hfz[c]);
                buf[i * ch + c] = x + hfz[c];
            }
            pre.advance();
            t.advance();
        }
    }
};

/* ------------------------------------------------------------------ effects as DMOs */
/* The standard effects are DirectX Media Objects on Windows (dsdmo.dll): besides their parameter
 * interface they answer IMediaObject and IMediaObjectInPlace, which process PCM 8/16-bit or 32-bit
 * float, mono or stereo, in place, in the format set as the input type (the output type must be the
 * same), and IMediaParams/IMediaParamInfo. These are sub-objects of the effect (their IUnknown is the
 * effect's). Lock order: the DMO state lock, then the device lock (never the other way round). */
TT_GUID(IID_IMediaObject_, 0xD8AD0F58, 0x5494, 0x4102, 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4);
TT_GUID(IID_IMediaObjectInPlace_, 0x651B9AD0, 0x0FC7, 0x4AA9, 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41);
TT_GUID(MEDIATYPE_Audio_, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(MEDIASUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(MEDIASUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(FORMAT_WaveFormatEx_, 0x05589F81, 0xC356, 0x11CE, 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A);
constexpr HRESULT DMO_E_INVALIDSTREAMINDEX = (HRESULT)0x80040201, DMO_E_TYPE_NOT_SET = (HRESULT)0x80040203,
    DMO_E_NOTACCEPTING = (HRESULT)0x80040204, DMO_E_TYPE_NOT_ACCEPTED = (HRESULT)0x80040205, DMO_E_NO_MORE_ITEMS = (HRESULT)0x80040206;
constexpr DWORD DMO_SET_TYPEF_TEST_ONLY = 1, DMO_SET_TYPEF_CLEAR = 2, DMO_INPUT_STATUSF_ACCEPT_DATA = 1,
    DMO_INPUT_DATA_BUFFERF_ALL = 0x7, DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE = 0x01000000, DMO_INPLACE_ZERO = 1;
struct DMO_MEDIA_TYPE { GUID majortype, subtype; BOOL bFixedSizeSamples, bTemporalCompression; ULONG lSampleSize; GUID formattype;
                        tt::IUnknown *pUnk; ULONG cbFormat; BYTE *pbFormat; };
struct DMO_OUTPUT_DATA_BUFFER { IMediaBuffer *pBuffer; DWORD dwStatus; REFERENCE_TIME rtTimestamp, rtTimelength; };
struct IMediaObject : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetInputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetOutputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetInputSizeInfo(DWORD i, DWORD *size, DWORD *lookahead, DWORD *align) = 0;
    virtual HRESULT WINAPI GetOutputSizeInfo(DWORD i, DWORD *size, DWORD *align) = 0;
    virtual HRESULT WINAPI GetInputMaxLatency(DWORD i, REFERENCE_TIME *lat) = 0;
    virtual HRESULT WINAPI SetInputMaxLatency(DWORD i, REFERENCE_TIME lat) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Discontinuity(DWORD i) = 0;
    virtual HRESULT WINAPI AllocateStreamingResources() = 0;
    virtual HRESULT WINAPI FreeStreamingResources() = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD i, DWORD *flags) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD i, IMediaBuffer *buf, DWORD flags, REFERENCE_TIME ts, REFERENCE_TIME len) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, DMO_OUTPUT_DATA_BUFFER *bufs, DWORD *status) = 0;
    virtual HRESULT WINAPI Lock(LONG lock) = 0;
};
struct IMediaObjectInPlace : tt::IUnknown {
    virtual HRESULT WINAPI Process(ULONG size, BYTE *data, REFERENCE_TIME start, DWORD flags) = 0;
    virtual HRESULT WINAPI Clone(IMediaObjectInPlace **out) = 0;
    virtual HRESULT WINAPI GetLatency(REFERENCE_TIME *lat) = 0;
};

/* IMediaParams/IMediaParamInfo: an effect's parameters by index, in the order of its DSFX
 * structure's members (all four bytes: float, or LONG/DWORD for whole and enumerated values) */
TT_GUID(IID_IMediaParams_, 0x6D6CBB61, 0xA223, 0x44AA, 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6E);
TT_GUID(IID_IMediaParamInfo_, 0x6D6CBB60, 0xA223, 0x44AA, 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6D);
TT_GUID(GUID_TIME_REFERENCE_, 0x93AD712B, 0xDAA0, 0x4FFE, 0xBC, 0x81, 0xB0, 0xCE, 0x50, 0x0F, 0xCD, 0xD9);
enum MpType { MPT_INT_ = 0, MPT_FLOAT_ = 1, MPT_BOOL_ = 2, MPT_ENUM_ = 3 };
struct MP_PARAMINFO_ { int mpType; DWORD mopCaps; float mpdMinValue, mpdMaxValue, mpdNeutralValue; WCHAR szUnitText[32], szLabel[32]; };
struct MP_ENVELOPE_SEGMENT_ { REFERENCE_TIME rtStart, rtEnd; float valStart, valEnd; int iCurve; DWORD flags; };
struct ParamDesc { const char *label, *unit; int type; float min, max, def; };
const ParamDesc gargle_params[] = { { "Rate", "Hz", MPT_INT_, 1, 1000, 20 }, { "WaveShape", "", MPT_ENUM_, 0, 1, 0 } };
const ParamDesc chorus_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Depth", "", MPT_FLOAT_, 0, 100, 10 },
    { "Feedback", "%", MPT_FLOAT_, -99, 99, 25 }, { "Frequency", "Hz", MPT_FLOAT_, 0, 10, 1.1f }, { "WaveShape", "", MPT_ENUM_, 0, 1, 1 },
    { "Delay", "ms", MPT_FLOAT_, 0, 20, 16 }, { "Phase", "", MPT_ENUM_, 0, 4, 3 } };
const ParamDesc flanger_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Depth", "", MPT_FLOAT_, 0, 100, 100 },
    { "Feedback", "%", MPT_FLOAT_, -99, 99, -50 }, { "Frequency", "Hz", MPT_FLOAT_, 0, 10, 0.25f }, { "WaveShape", "", MPT_ENUM_, 0, 1, 1 },
    { "Delay", "ms", MPT_FLOAT_, 0, 4, 2 }, { "Phase", "", MPT_ENUM_, 0, 4, 2 } };
const ParamDesc echo_params[] = { { "WetDryMix", "%", MPT_FLOAT_, 0, 100, 50 }, { "Feedback", "%", MPT_FLOAT_, 0, 100, 50 },
    { "LeftDelay", "ms", MPT_FLOAT_, 1, 2000, 500 }, { "RightDelay", "ms", MPT_FLOAT_, 1, 2000, 500 }, { "PanDelay", "", MPT_BOOL_, 0, 1, 0 } };
const ParamDesc distortion_params[] = { { "Gain", "dB", MPT_FLOAT_, -60, 0, -18 }, { "Edge", "%", MPT_FLOAT_, 0, 100, 15 },
    { "PostEQCenterFrequency", "Hz", MPT_FLOAT_, 100, 8000, 2400 }, { "PostEQBandwidth", "Hz", MPT_FLOAT_, 100, 8000, 2400 },
    { "PreLowpassCutoff", "Hz", MPT_FLOAT_, 100, 8000, 8000 } };
const ParamDesc compressor_params[] = { { "Gain", "dB", MPT_FLOAT_, -60, 60, 0 }, { "Attack", "ms", MPT_FLOAT_, 0.01f, 500, 10 },
    { "Release", "ms", MPT_FLOAT_, 50, 3000, 200 }, { "Threshold", "dB", MPT_FLOAT_, -60, 0, -20 }, { "Ratio", "", MPT_FLOAT_, 1, 100, 3 },
    { "Predelay", "ms", MPT_FLOAT_, 0, 4, 4 } };
const ParamDesc parameq_params[] = { { "Center", "Hz", MPT_FLOAT_, 80, 16000, 8000 }, { "Bandwidth", "Semitones", MPT_FLOAT_, 1, 36, 12 },
    { "Gain", "dB", MPT_FLOAT_, -15, 15, 0 } };
const ParamDesc waves_params[] = { { "InGain", "dB", MPT_FLOAT_, -96, 0, 0 }, { "ReverbMix", "dB", MPT_FLOAT_, -96, 0, 0 },
    { "ReverbTime", "ms", MPT_FLOAT_, 0.001f, 3000, 1000 }, { "HighFreqRTRatio", "", MPT_FLOAT_, 0.001f, 0.999f, 0.001f } };
const ParamDesc i3dl2_params[] = { { "Room", "mB", MPT_INT_, -10000, 0, -1000 }, { "RoomHF", "mB", MPT_INT_, -10000, 0, -100 },
    { "RoomRolloffFactor", "", MPT_FLOAT_, 0, 10, 0 }, { "DecayTime", "s", MPT_FLOAT_, 0.1f, 20, 1.49f }, { "DecayHFRatio", "", MPT_FLOAT_, 0.1f, 2, 0.83f },
    { "Reflections", "mB", MPT_INT_, -10000, 1000, -2602 }, { "ReflectionsDelay", "s", MPT_FLOAT_, 0, 0.3f, 0.007f },
    { "Reverb", "mB", MPT_INT_, -10000, 2000, 200 }, { "ReverbDelay", "s", MPT_FLOAT_, 0, 0.1f, 0.011f }, { "Diffusion", "%", MPT_FLOAT_, 0, 100, 100 },
    { "Density", "%", MPT_FLOAT_, 0, 100, 100 }, { "HFReference", "Hz", MPT_FLOAT_, 20, 20000, 5000 } };
struct IMediaParams_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParam(DWORD i, float *v) = 0;
    virtual HRESULT WINAPI SetParam(DWORD i, float v) = 0;
    virtual HRESULT WINAPI AddEnvelope(DWORD i, DWORD n, MP_ENVELOPE_SEGMENT_ *seg) = 0;
    virtual HRESULT WINAPI FlushEnvelope(DWORD i, REFERENCE_TIME start, REFERENCE_TIME end) = 0;
    virtual HRESULT WINAPI SetTimeFormat(GUID fmt, DWORD unit) = 0;
};
struct IMediaParamInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParamCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetParamInfo(DWORD i, MP_PARAMINFO_ *info) = 0;
    virtual HRESULT WINAPI GetParamText(DWORD i, WCHAR **text) = 0;
    virtual HRESULT WINAPI GetNumTimeFormats(DWORD *n) = 0;
    virtual HRESULT WINAPI GetSupportedTimeFormat(DWORD i, GUID *fmt) = 0;
    virtual HRESULT WINAPI GetCurrentTimeFormat(GUID *fmt, DWORD *unit) = 0;
};

/* the DMO state of one effect; `owner` is the effect object (identity and reference count) */
struct DmoState {
    tt::IUnknown *owner = nullptr;
    FxCore *core = nullptr;
    GUID clsid = {};
    HRESULT (*clone)(tt::IUnknown *owner, tt::IUnknown **out) = nullptr;   /* a new effect with the same parameters */
    const ParamDesc *params = nullptr;   /* the parameters, in the order of the DSFX structure */
    DWORD nparams = 0;
    void (*get)(tt::IUnknown *owner, uint32_t *words) = nullptr;            /* the DSFX structure */
    HRESULT (*set)(tt::IUnknown *owner, const uint32_t *words) = nullptr;   /* SetAllParameters */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    WAVEFORMATEX in = {}, out = {};
    bool in_set = false, out_set = false;
    bool attached = false;   /* on a buffer: the types are the buffer's format and stay */
    std::mutex pm;           /* parameter changes: SetParam's read-modify-write is atomic against SetAllParameters */
    IMediaBuffer *held = nullptr;   /* ProcessInput's buffer until ProcessOutput used it up */
    DWORD held_pos = 0;
    std::vector<float> scratch;
    ~DmoState() { if (held) held->Release(); }
    /* whether wf is a format the effects take (Waves reverb: no 8-bit) */
    bool acceptable(const DMO_MEDIA_TYPE *mt) const
    {
        if (mt->majortype != MEDIATYPE_Audio_ || (mt->subtype != MEDIASUBTYPE_PCM_ && mt->subtype != MEDIASUBTYPE_IEEE_FLOAT_) ||
            mt->formattype != FORMAT_WaveFormatEx_ || !mt->pbFormat || mt->cbFormat < sizeof(WAVEFORMATEX))
            return false;
        const WAVEFORMATEX *f = (const WAVEFORMATEX *)mt->pbFormat;
        if (f->wFormatTag == 1 /* PCM */) { if (f->wBitsPerSample != 8 && f->wBitsPerSample != 16) return false; }
        else if (f->wFormatTag == 3 /* IEEE float */) { if (f->wBitsPerSample != 32) return false; }
        else return false;
        if (f->nChannels != 1 && f->nChannels != 2) return false;
        if (!f->nSamplesPerSec) return false;
        /* bug: an nBlockAlign of 0 was taken and ProcessOutput divided by it */
        if (f->nBlockAlign != f->nChannels * f->wBitsPerSample / 8 || f->nAvgBytesPerSec != f->nSamplesPerSec * f->nBlockAlign) return false;
        if (clsid == GUID_DSFX_WAVES_REVERB && f->wBitsPerSample == 8) return false;   /* documented: no 8-bit PCM */
        return true;
    }
    static HRESULT fill(DMO_MEDIA_TYPE *mt, const WAVEFORMATEX &f)
    {
        BYTE *fmt = (BYTE *)tt_heap_alloc(sizeof f, true);   /* CoTaskMemAlloc: MoFreeMediaType frees it */
        if (!fmt) return E_OUTOFMEMORY;
        memcpy(fmt, &f, sizeof f);
        memset(mt, 0, sizeof *mt);
        mt->majortype = MEDIATYPE_Audio_;
        mt->subtype = f.wFormatTag == 3 ? MEDIASUBTYPE_IEEE_FLOAT_ : MEDIASUBTYPE_PCM_;
        mt->bFixedSizeSamples = TRUE;
        mt->lSampleSize = f.nBlockAlign;
        mt->formattype = FORMAT_WaveFormatEx_;
        mt->cbFormat = sizeof f;
        mt->pbFormat = fmt;
        return S_OK;
    }
    /* runs the effect in place over whole frames of data in the input format (zero: the input is
     * silence, DMO_INPLACE_ZERO) */
    void run(BYTE *data, DWORD bytes, bool zero = false)
    {
        const WAVEFORMATEX &f = in;
        bool is_float = f.wFormatTag == 3 || (f.wFormatTag == 0xFFFE && f.wBitsPerSample == 32);
        if (!(f.wBitsPerSample == 8 || f.wBitsPerSample == 16 || (f.wBitsPerSample == 32 && is_float))) return;   /* a buffer format the DSP does not read */
        UINT32 bps = f.wBitsPerSample / 8, ch = f.nChannels ? f.nChannels : 1, frames = bytes / (bps * ch);
        if (!frames) return;
        if (zero) memset(data, bps == 1 ? 0x80 : 0, (size_t)frames * bps * ch);
        scratch.resize((size_t)frames * ch);
        float *x = scratch.data();
        size_t n = (size_t)frames * ch;
        if (bps == 1) for (size_t i = 0; i < n; i++) x[i] = (data[i] - 128) / 128.0f;
        else if (bps == 2) for (size_t i = 0; i < n; i++) { int16_t v; memcpy(&v, data + 2 * i, 2); x[i] = v / 32768.0f; }
        else memcpy(x, data, n * 4);
        pthread_mutex_t *l = core->lock;   /* attached to a buffer: the mixer shares the state */
        for (UINT32 done = 0; done < frames; ) {   /* in slices: the mixer never waits long behind an application's Process */
            UINT32 k = frames - done < 256 ? frames - done : 256;
            if (l) pthread_mutex_lock(l);
            core->process(x + (size_t)done * ch, k);
            if (l) pthread_mutex_unlock(l);
            done += k;
        }
        if (bps == 1) for (size_t i = 0; i < n; i++) { float v = x[i] * 128.0f + 128.0f; data[i] = (BYTE)(v < 0 ? 0 : v > 255 ? 255 : lrintf(v)); }
        else if (bps == 2) for (size_t i = 0; i < n; i++) { float v = x[i] * 32768.0f; int16_t o = (int16_t)(v < -32768 ? -32768 : v > 32767 ? 32767 : lrintf(v)); memcpy(data + 2 * i, &o, 2); }
        else memcpy(data, x, n * 4);
    }
};

void dmo_attach(DmoState *d, const BYTE *wfx, size_t n)
{
    tt::ScopedLock l(d->m);
    WAVEFORMATEX f = {};
    memcpy(&f, wfx, n < sizeof f ? n : sizeof f);
    f.cbSize = 0;
    if (d->held) { d->held->Release(); d->held = nullptr; }
    d->in = d->out = f;
    d->in_set = d->out_set = d->attached = true;
}
void dmo_detach(DmoState *d)
{
    tt::ScopedLock l(d->m);
    d->attached = d->in_set = d->out_set = false;
    d->in = d->out = {};
}

class DmoObject final : public IMediaObject {
public:
    DmoState *st;
    explicit DmoObject(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out) return E_POINTER;
        *in = *out = 1;
        return S_OK;
    }
    HRESULT WINAPI GetInputStreamInfo(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!flags) return E_POINTER;
        *flags = 0x1 | 0x4;   /* DMO_INPUT_STREAMF_WHOLE_SAMPLES | FIXED_SAMPLE_SIZE */
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamInfo(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!flags) return E_POINTER;
        *flags = 0x1 | 0x4;   /* DMO_OUTPUT_STREAMF_WHOLE_SAMPLES | FIXED_SAMPLE_SIZE */
        return S_OK;
    }
    /* the preferred types: partial PCM, then partial float (the output: the input type once set) */
    HRESULT WINAPI GetInputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (type >= 2) return DMO_E_NO_MORE_ITEMS;
        if (!mt) return S_OK;
        memset(mt, 0, sizeof *mt);
        mt->majortype = MEDIATYPE_Audio_;
        mt->subtype = type ? MEDIASUBTYPE_IEEE_FLOAT_ : MEDIASUBTYPE_PCM_;
        return S_OK;
    }
    HRESULT WINAPI GetOutputType(DWORD i, DWORD type, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        tt::ScopedLock l(st->m);
        if (!st->in_set) return DMO_E_TYPE_NOT_SET;
        if (type) return DMO_E_NO_MORE_ITEMS;
        return mt ? DmoState::fill(mt, st->in) : S_OK;
    }
    HRESULT WINAPI SetInputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (flags & ~(DMO_SET_TYPEF_TEST_ONLY | DMO_SET_TYPEF_CLEAR)) return E_INVALIDARG;
        if (flags & DMO_SET_TYPEF_CLEAR) {
            tt::ScopedLock l(st->m);
            if (st->attached) return DMO_E_TYPE_NOT_ACCEPTED;   /* a buffer's effect keeps the buffer's format */
            st->in_set = st->out_set = false;   /* the output type depends on the input type */
            st->in = st->out = {};
            return S_OK;
        }
        if (!mt) return E_POINTER;
        if (!st->acceptable(mt)) return DMO_E_TYPE_NOT_ACCEPTED;
        tt::ScopedLock l(st->m);
        WAVEFORMATEX f;
        memcpy(&f, mt->pbFormat, sizeof f);
        f.cbSize = 0;
        if (st->attached) return memcmp(&f, &st->in, sizeof f) ? DMO_E_TYPE_NOT_ACCEPTED : S_OK;   /* only the buffer's format */
        if (flags & DMO_SET_TYPEF_TEST_ONLY) return S_OK;
        if (st->held) { st->held->Release(); st->held = nullptr; }
        if (st->out_set && memcmp(&st->out, &f, sizeof f)) { st->out_set = false; st->out = {}; }   /* no longer the same format */
        st->in = f; st->in_set = true;
        pthread_mutex_t *dl = st->core->lock;
        if (dl) pthread_mutex_lock(dl);
        st->core->configure(f.nSamplesPerSec, f.nChannels);
        if (dl) pthread_mutex_unlock(dl);
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (flags & ~(DMO_SET_TYPEF_TEST_ONLY | DMO_SET_TYPEF_CLEAR)) return E_INVALIDARG;
        tt::ScopedLock l(st->m);
        if (flags & DMO_SET_TYPEF_CLEAR) { if (st->attached) return DMO_E_TYPE_NOT_ACCEPTED; st->out_set = false; st->out = {}; return S_OK; }
        if (!mt) return E_POINTER;
        if (!st->acceptable(mt)) return DMO_E_TYPE_NOT_ACCEPTED;
        WAVEFORMATEX f;
        memcpy(&f, mt->pbFormat, sizeof f);
        /* in place: the output is the input format exactly */
        if (!st->in_set || f.wFormatTag != st->in.wFormatTag || f.nChannels != st->in.nChannels || f.nSamplesPerSec != st->in.nSamplesPerSec ||
            f.wBitsPerSample != st->in.wBitsPerSample || f.nBlockAlign != st->in.nBlockAlign || f.nAvgBytesPerSec != st->in.nAvgBytesPerSec)
            return DMO_E_TYPE_NOT_ACCEPTED;
        if (flags & DMO_SET_TYPEF_TEST_ONLY) return S_OK;
        st->out = st->in; st->out_set = true;
        return S_OK;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!mt) return E_POINTER;
        tt::ScopedLock l(st->m);
        return st->in_set ? DmoState::fill(mt, st->in) : DMO_E_TYPE_NOT_SET;
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD i, DMO_MEDIA_TYPE *mt) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!mt) return E_POINTER;
        tt::ScopedLock l(st->m);
        return st->out_set ? DmoState::fill(mt, st->out) : DMO_E_TYPE_NOT_SET;
    }
    HRESULT WINAPI GetInputSizeInfo(DWORD i, DWORD *size, DWORD *lookahead, DWORD *align) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!size || !lookahead || !align) return E_POINTER;
        tt::ScopedLock l(st->m);
        if (!st->in_set) return DMO_E_TYPE_NOT_SET;
        *size = st->in.nBlockAlign; *lookahead = 0; *align = 1;
        return S_OK;
    }
    HRESULT WINAPI GetOutputSizeInfo(DWORD i, DWORD *size, DWORD *align) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!size || !align) return E_POINTER;
        tt::ScopedLock l(st->m);
        if (!st->out_set) return DMO_E_TYPE_NOT_SET;
        *size = st->out.nBlockAlign; *align = 1;
        return S_OK;
    }
    /* no latency to bound: the effects process in place */
    HRESULT WINAPI GetInputMaxLatency(DWORD, REFERENCE_TIME *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetInputMaxLatency(DWORD, REFERENCE_TIME) override { return E_NOTIMPL; }
    HRESULT WINAPI Flush() override
    {
        tt::ScopedLock l(st->m);
        if (st->held) { st->held->Release(); st->held = nullptr; }
        if (st->in_set) {   /* drops the effect's tail */
            pthread_mutex_t *dl = st->core->lock;
            if (dl) pthread_mutex_lock(dl);
            st->core->configure(st->in.nSamplesPerSec, st->in.nChannels);
            if (dl) pthread_mutex_unlock(dl);
        }
        return S_OK;
    }
    HRESULT WINAPI Discontinuity(DWORD i) override { return i ? DMO_E_INVALIDSTREAMINDEX : S_OK; }
    HRESULT WINAPI AllocateStreamingResources() override { return S_OK; }
    HRESULT WINAPI FreeStreamingResources() override { return S_OK; }
    HRESULT WINAPI GetInputStatus(DWORD i, DWORD *flags) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!flags) return E_POINTER;
        tt::ScopedLock l(st->m);
        *flags = st->held ? 0 : DMO_INPUT_STATUSF_ACCEPT_DATA;
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD i, IMediaBuffer *buf, DWORD flags, REFERENCE_TIME, REFERENCE_TIME) override
    {
        if (i) return DMO_E_INVALIDSTREAMINDEX;
        if (!buf) return E_POINTER;
        if (flags & ~DMO_INPUT_DATA_BUFFERF_ALL) return E_INVALIDARG;
        tt::ScopedLock l(st->m);
        if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
        if (st->held) return DMO_E_NOTACCEPTING;
        BYTE *p; DWORD len;
        if (buf->GetBufferAndLength(&p, &len) != S_OK) return E_FAIL;
        if (!len) return S_FALSE;   /* nothing to process */
        buf->AddRef();
        st->held = buf; st->held_pos = 0;
        return S_OK;
    }
    /* copies what fits of the held input into the output buffer and processes it there */
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD count, DMO_OUTPUT_DATA_BUFFER *bufs, DWORD *status) override
    {
        (void)flags;
        if (!status) return E_POINTER;
        *status = 0;
        if (count != 1) return E_INVALIDARG;
        if (!bufs) return E_POINTER;
        bufs[0].dwStatus = 0;
        tt::ScopedLock l(st->m);
        if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
        if (!st->held) return S_FALSE;   /* no input: no output */
        if (!bufs[0].pBuffer) return E_POINTER;
        BYTE *src, *dst; DWORD slen, dlen, dmax;
        if (st->held->GetBufferAndLength(&src, &slen) != S_OK || bufs[0].pBuffer->GetBufferAndLength(&dst, &dlen) != S_OK ||
            bufs[0].pBuffer->GetMaxLength(&dmax) != S_OK || dmax < dlen)
            return E_FAIL;
        DWORD block = st->in.nBlockAlign, left = slen > st->held_pos ? slen - st->held_pos : 0;
        DWORD n = dmax - dlen < left ? dmax - dlen : left;
        n -= n % block;
        if (!n && left >= block) { bufs[0].dwStatus = DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE; return S_FALSE; }   /* no room */
        memcpy(dst + dlen, src + st->held_pos, n);
        st->run(dst + dlen, n);
        bufs[0].pBuffer->SetLength(dlen + n);
        st->held_pos += n;
        if (slen - st->held_pos < block) { st->held->Release(); st->held = nullptr; }   /* used up (a partial frame is dropped) */
        else bufs[0].dwStatus = DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE;
        return S_OK;
    }
    HRESULT WINAPI Lock(LONG) override { return S_OK; }
};

class DmoInPlace final : public IMediaObjectInPlace {
public:
    DmoState *st;
    explicit DmoInPlace(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI Process(ULONG size, BYTE *data, REFERENCE_TIME, DWORD flags) override
    {
        if (flags & ~DMO_INPLACE_ZERO) return E_INVALIDARG;
        if (size && !data) return E_POINTER;
        tt::ScopedLock l(st->m);
        if (!st->in_set || !st->out_set) return DMO_E_TYPE_NOT_SET;
        st->run(data, size, flags & DMO_INPLACE_ZERO);   /* bug: the zero flag was ignored */
        return S_OK;
    }
    HRESULT WINAPI Clone(IMediaObjectInPlace **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        tt::IUnknown *o = nullptr;
        HRESULT hr = st->clone(st->owner, &o);
        if (hr != S_OK) return hr;
        IMediaObject *mo = nullptr;
        o->QueryInterface(IID_IMediaObject_, (void **)&mo);
        tt::ScopedLock l(st->m);
        if (mo && st->in_set) {   /* the types carry over */
            DMO_MEDIA_TYPE mt;
            if (DmoState::fill(&mt, st->in) == S_OK) {
                mo->SetInputType(0, &mt, 0);
                if (st->out_set) mo->SetOutputType(0, &mt, 0);
                tt_heap_free(mt.pbFormat);
            }
        }
        if (mo) mo->Release();
        hr = o->QueryInterface(IID_IMediaObjectInPlace_, (void **)out);
        o->Release();
        return hr;
    }
    HRESULT WINAPI GetLatency(REFERENCE_TIME *lat) override
    {
        if (!lat) return E_POINTER;
        *lat = 0;
        return S_OK;
    }
};

class DmoParams final : public IMediaParams_ {
public:
    DmoState *st;
    explicit DmoParams(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI GetParam(DWORD i, float *v) override
    {
        if (!v) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        uint32_t w[16];
        std::lock_guard<std::mutex> l(st->pm);
        st->get(st->owner, w);
        if (st->params[i].type == MPT_FLOAT_) memcpy(v, &w[i], 4);
        else *v = (float)(int32_t)w[i];
        return S_OK;
    }
    HRESULT WINAPI SetParam(DWORD i, float v) override
    {
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        if (!(v >= d.min && v <= d.max)) return E_INVALIDARG;
        uint32_t w[16];
        std::lock_guard<std::mutex> l(st->pm);   /* bug: a SetAllParameters in between was lost */
        st->get(st->owner, w);
        if (d.type == MPT_FLOAT_) memcpy(&w[i], &v, 4);
        else w[i] = (uint32_t)(int32_t)lrintf(v);
        return st->set(st->owner, w);
    }
    /* curves over time: not supported by these effects here (parameters change at once with SetParam) */
    HRESULT WINAPI AddEnvelope(DWORD i, DWORD, MP_ENVELOPE_SEGMENT_ *) override { return i >= st->nparams ? E_INVALIDARG : E_NOTIMPL; }
    HRESULT WINAPI FlushEnvelope(DWORD i, REFERENCE_TIME, REFERENCE_TIME) override { return i >= st->nparams && i != 0xFFFFFFFF ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI SetTimeFormat(GUID fmt, DWORD) override { return fmt == GUID_TIME_REFERENCE_ ? S_OK : E_INVALIDARG; }
};
class DmoParamInfo final : public IMediaParamInfo_ {
public:
    DmoState *st;
    explicit DmoParamInfo(DmoState *s) : st(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return st->owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return st->owner->AddRef(); }
    ULONG WINAPI Release() override { return st->owner->Release(); }
    HRESULT WINAPI GetParamCount(DWORD *n) override { if (!n) return E_POINTER; *n = st->nparams; return S_OK; }
    HRESULT WINAPI GetParamInfo(DWORD i, MP_PARAMINFO_ *info) override
    {
        if (!info) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        memset(info, 0, sizeof *info);
        info->mpType = d.type;
        info->mopCaps = 1;   /* MP_CAPS_CURVE_JUMP */
        info->mpdMinValue = d.min; info->mpdMaxValue = d.max; info->mpdNeutralValue = d.def;
        for (int k = 0; d.unit[k] && k < 31; k++) info->szUnitText[k] = (WCHAR)d.unit[k];
        for (int k = 0; d.label[k] && k < 31; k++) info->szLabel[k] = (WCHAR)d.label[k];
        return S_OK;
    }
    /* "label\0unit\0" (plus the names of enumerated values), CoTaskMemAlloc'd */
    HRESULT WINAPI GetParamText(DWORD i, WCHAR **text) override
    {
        if (!text) return E_POINTER;
        if (i >= st->nparams) return E_INVALIDARG;
        const ParamDesc &d = st->params[i];
        size_t ll = strlen(d.label), ul = strlen(d.unit);
        WCHAR *t = (WCHAR *)tt_heap_alloc((ll + ul + 3) * sizeof(WCHAR), true);
        if (!t) return E_OUTOFMEMORY;
        for (size_t k = 0; k < ll; k++) t[k] = (WCHAR)d.label[k];
        for (size_t k = 0; k < ul; k++) t[ll + 1 + k] = (WCHAR)d.unit[k];
        *text = t;
        return S_OK;
    }
    HRESULT WINAPI GetNumTimeFormats(DWORD *n) override { if (!n) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetSupportedTimeFormat(DWORD i, GUID *fmt) override
    {
        if (!fmt) return E_POINTER;
        if (i) return E_INVALIDARG;
        *fmt = GUID_TIME_REFERENCE_;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentTimeFormat(GUID *fmt, DWORD *unit) override
    {
        if (!fmt || !unit) return E_POINTER;
        *fmt = GUID_TIME_REFERENCE_; *unit = 0;
        return S_OK;
    }
};

/* the DMO sub-objects of an effect; QueryInterface of the effect hands them out */
struct DmoParts {
    DmoState st;
    DmoObject mo{ &st };
    DmoInPlace mip{ &st };
    DmoParams mp{ &st };
    DmoParamInfo mpi{ &st };
    bool answer(const GUID &iid, void **out)
    {
        tt::IUnknown *r = iid == IID_IMediaObject_ ? static_cast<tt::IUnknown *>(&mo) : iid == IID_IMediaObjectInPlace_ ? static_cast<tt::IUnknown *>(&mip)
                        : iid == IID_IMediaParams_ ? static_cast<tt::IUnknown *>(&mp) : iid == IID_IMediaParamInfo_ ? static_cast<tt::IUnknown *>(&mpi) : nullptr;
        if (!r) return false;
        st.owner->AddRef();
        *out = r;
        return true;
    }
};
template <class P> const ParamDesc *param_table(const GUID &clsid, DWORD *n)
{
    struct T { const GUID *c; const ParamDesc *p; DWORD n; };
    static const T t[] = {
        { &GUID_DSFX_STANDARD_GARGLE, gargle_params, 2 }, { &GUID_DSFX_STANDARD_CHORUS, chorus_params, 7 },
        { &GUID_DSFX_STANDARD_FLANGER, flanger_params, 7 }, { &GUID_DSFX_STANDARD_ECHO, echo_params, 5 },
        { &GUID_DSFX_STANDARD_DISTORTION, distortion_params, 5 }, { &GUID_DSFX_STANDARD_COMPRESSOR, compressor_params, 6 },
        { &GUID_DSFX_STANDARD_PARAMEQ, parameq_params, 3 }, { &GUID_DSFX_WAVES_REVERB, waves_params, 4 },
        { &GUID_DSFX_STANDARD_I3DL2REVERB, i3dl2_params, 12 },
    };
    for (const T &e : t) if (*e.c == clsid) { *n = e.n; return e.p; }
    *n = 0;
    return nullptr;
}
HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core);

/* the COM side: IUnknown plus the parameter interface */
template <class Core, class P> class FxObj final : public tt::Com<FxObj<Core, P>, IDirectSoundFX<P>> {
public:
    Core core;
    const GUID *iid;
    DmoParts dmo;
    FxObj(const GUID *i, const GUID &clsid) : iid(i)
    {
        dmo.st.owner = this; dmo.st.core = &core; dmo.st.clsid = clsid; core.dmo = &dmo.st;
        static_assert(sizeof(P) % 4 == 0 && sizeof(P) <= 64);
        dmo.st.params = param_table<P>(clsid, &dmo.st.nparams);
        dmo.st.get = [](tt::IUnknown *o, uint32_t *w) {
            auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
            P p;
            self->GetAllParameters(&p);
            memcpy(w, &p, sizeof p);
        };
        dmo.st.set = [](tt::IUnknown *o, const uint32_t *w) -> HRESULT {
            auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
            P p;
            memcpy(&p, w, sizeof p);
            return self->apply(&p);   /* the caller holds dmo.st.pm */
        };
        dmo.st.clone = [](tt::IUnknown *o, tt::IUnknown **out) -> HRESULT {
            auto *self = static_cast<FxObj *>(static_cast<IDirectSoundFX<P> *>(o));
            FxCore *c;
            HRESULT hr = create_fx(self->dmo.st.clsid, out, &c);
            if (hr == S_OK) { pthread_mutex_t *l = self->core.lock; if (l) pthread_mutex_lock(l); P p = self->core.p; if (l) pthread_mutex_unlock(l);
                              static_cast<Core *>(c)->p = p; static_cast<Core *>(c)->update(); }
            return hr;
        };
    }
    HRESULT WINAPI QueryInterface(const GUID &id, void **out) override
    {
        if (out && dmo.answer(id, out)) return S_OK;
        return this->qi(id, out, { iid });
    }
    HRESULT apply(const P *p)
    {
        if (!p) return E_POINTER;
        if (!Core::valid(*p)) return E_INVALIDARG;
        pthread_mutex_t *l = core.lock;
        if (l) pthread_mutex_lock(l);
        core.p = *p;
        core.update();
        if (l) pthread_mutex_unlock(l);
        return S_OK;
    }
    HRESULT WINAPI SetAllParameters(const P *p) override { std::lock_guard<std::mutex> g(dmo.st.pm); return apply(p); }
    HRESULT WINAPI GetAllParameters(P *p) override
    {
        if (!p) return E_POINTER;
        pthread_mutex_t *l = core.lock;
        if (l) pthread_mutex_lock(l);
        *p = core.p;
        if (l) pthread_mutex_unlock(l);
        return S_OK;
    }
};
class I3DL2Obj final : public tt::Com<I3DL2Obj, IDirectSoundFXI3DL2Reverb> {
public:
    I3DL2Core core;
    DmoParts dmo;
    I3DL2Obj()
    {
        dmo.st.owner = this; dmo.st.core = &core; dmo.st.clsid = GUID_DSFX_STANDARD_I3DL2REVERB; core.dmo = &dmo.st;
        dmo.st.params = param_table<DSFXI3DL2Reverb>(GUID_DSFX_STANDARD_I3DL2REVERB, &dmo.st.nparams);
        dmo.st.get = [](tt::IUnknown *o, uint32_t *w) {
            DSFXI3DL2Reverb p;
            static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o))->GetAllParameters(&p);
            memcpy(w, &p, sizeof p);
        };
        dmo.st.set = [](tt::IUnknown *o, const uint32_t *w) -> HRESULT {
            DSFXI3DL2Reverb p;
            memcpy(&p, w, sizeof p);
            return static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o))->apply(&p);   /* under dmo.st.pm */
        };
        dmo.st.clone = [](tt::IUnknown *o, tt::IUnknown **out) -> HRESULT {
            auto *self = static_cast<I3DL2Obj *>(static_cast<IDirectSoundFXI3DL2Reverb *>(o));
            auto *n = new I3DL2Obj();
            self->locked([&] { n->core.p = self->core.p; n->core.preset = self->core.preset; });
            n->core.quality = self->core.quality;
            n->core.update();
            *out = n;
            return S_OK;
        };
    }
    template <class F> void locked(F f) { pthread_mutex_t *l = core.lock; if (l) pthread_mutex_lock(l); f(); if (l) pthread_mutex_unlock(l); }
    HRESULT WINAPI QueryInterface(const GUID &id, void **out) override
    {
        if (out && dmo.answer(id, out)) return S_OK;
        return qi(id, out, { &IID_IDirectSoundFXI3DL2Reverb });
    }
    HRESULT apply(const DSFXI3DL2Reverb *p)
    {
        if (!p) return E_POINTER;
        if (!I3DL2Core::valid(*p)) return E_INVALIDARG;
        locked([&] { core.p = *p; core.update(); });
        return S_OK;
    }
    HRESULT WINAPI SetAllParameters(const DSFXI3DL2Reverb *p) override { std::lock_guard<std::mutex> g(dmo.st.pm); return apply(p); }
    HRESULT WINAPI GetAllParameters(DSFXI3DL2Reverb *p) override { if (!p) return E_POINTER; locked([&] { *p = core.p; }); return S_OK; }
    HRESULT WINAPI SetPreset(DWORD preset) override
    {
        if (preset >= sizeof i3dl2_presets / sizeof *i3dl2_presets) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(dmo.st.pm);
        locked([&] { core.p = i3dl2_presets[preset]; core.preset = preset; core.update(); });
        return S_OK;
    }
    HRESULT WINAPI GetPreset(DWORD *preset) override { if (!preset) return E_POINTER; *preset = core.preset; return S_OK; }
    HRESULT WINAPI SetQuality(LONG q) override { if (q < 0 || q > 3) return E_INVALIDARG; core.quality = q; return S_OK; }
    HRESULT WINAPI GetQuality(LONG *q) override { if (!q) return E_POINTER; *q = core.quality; return S_OK; }
};

template <class Core, class P> HRESULT make_fx(const GUID *iid, const GUID &clsid, tt::IUnknown **obj, FxCore **core)
{
    auto *o = new FxObj<Core, P>(iid, clsid);
    *obj = o;
    *core = &o->core;
    return S_OK;
}

HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core)
{
    *obj = nullptr; *core = nullptr;
    if (clsid == GUID_DSFX_STANDARD_GARGLE) return make_fx<GargleCore, DSFXGargle>(&IID_IDirectSoundFXGargle, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_CHORUS) return make_fx<ModCore<false>, DSFXChorus>(&IID_IDirectSoundFXChorus, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_FLANGER) return make_fx<ModCore<true>, DSFXFlanger>(&IID_IDirectSoundFXFlanger, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_ECHO) return make_fx<EchoCore, DSFXEcho>(&IID_IDirectSoundFXEcho, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_DISTORTION) return make_fx<DistortionCore, DSFXDistortion>(&IID_IDirectSoundFXDistortion, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_COMPRESSOR) return make_fx<CompressorCore, DSFXCompressor>(&IID_IDirectSoundFXCompressor, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_PARAMEQ) return make_fx<ParamEqCore, DSFXParamEq>(&IID_IDirectSoundFXParamEq, clsid, obj, core);
    if (clsid == GUID_DSFX_WAVES_REVERB) return make_fx<WavesCore, DSFXWavesReverb>(&IID_IDirectSoundFXWavesReverb, clsid, obj, core);
    if (clsid == GUID_DSFX_STANDARD_I3DL2REVERB) {
        auto *o = new I3DL2Obj();
        *obj = o;
        *core = &o->core;
        return S_OK;
    }
    return REGDB_E_CLASSNOTREG;
}
} // namespace

/* the standard effects as COM classes (dsdmo.dll on Windows: their GUIDs are the CLSIDs) */
template <const GUID &C> HRESULT create_fx_com(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    tt::IUnknown *o; FxCore *c;
    HRESULT hr = create_fx(C, &o, &c);
    if (hr != S_OK) return hr;
    hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
TT_COM_CLASS(DSFX_Gargle, GUID_DSFX_STANDARD_GARGLE, create_fx_com<GUID_DSFX_STANDARD_GARGLE>)
TT_COM_CLASS(DSFX_Chorus, GUID_DSFX_STANDARD_CHORUS, create_fx_com<GUID_DSFX_STANDARD_CHORUS>)
TT_COM_CLASS(DSFX_Flanger, GUID_DSFX_STANDARD_FLANGER, create_fx_com<GUID_DSFX_STANDARD_FLANGER>)
TT_COM_CLASS(DSFX_Echo, GUID_DSFX_STANDARD_ECHO, create_fx_com<GUID_DSFX_STANDARD_ECHO>)
TT_COM_CLASS(DSFX_Distortion, GUID_DSFX_STANDARD_DISTORTION, create_fx_com<GUID_DSFX_STANDARD_DISTORTION>)
TT_COM_CLASS(DSFX_Compressor, GUID_DSFX_STANDARD_COMPRESSOR, create_fx_com<GUID_DSFX_STANDARD_COMPRESSOR>)
TT_COM_CLASS(DSFX_ParamEq, GUID_DSFX_STANDARD_PARAMEQ, create_fx_com<GUID_DSFX_STANDARD_PARAMEQ>)
TT_COM_CLASS(DSFX_I3DL2Reverb, GUID_DSFX_STANDARD_I3DL2REVERB, create_fx_com<GUID_DSFX_STANDARD_I3DL2REVERB>)
TT_COM_CLASS(DSFX_WavesReverb, GUID_DSFX_WAVES_REVERB, create_fx_com<GUID_DSFX_WAVES_REVERB>)

TT_COM_CLASS(DirectSound, CLSID_DirectSound, create_ds)
TT_COM_CLASS(DirectSound8, CLSID_DirectSound8, create_ds8)
TT_COM_CLASS(DirectSoundCapture, CLSID_DirectSoundCapture, create_dsc)
TT_COM_CLASS(DirectSoundCapture8, CLSID_DirectSoundCapture8, create_dsc)
TT_COM_CLASS(DirectSoundFullDuplex, CLSID_DirectSoundFullDuplex, create_fd)

/* ------------------------------------------------------------------ exports */

static HRESULT ds_create(const GUID *guid, IDirectSound **out, tt::IUnknown *outer, bool v8)
{
    if (!out) return DSERR_INVALIDPARAM;
    *out = nullptr;
    if (outer) return DSERR_NOAGGREGATION;
    DSound *d = new DSound(v8);
    HRESULT hr = d->Initialize(guid);
    if (hr != DS_OK_) { d->Release(); return hr; }
    *out = d;
    return DS_OK_;
}
static WINAPI HRESULT tt_DirectSoundCreate(const GUID *guid, IDirectSound **out, tt::IUnknown *outer) { return ds_create(guid, out, outer, false); }
static WINAPI HRESULT tt_DirectSoundCreate8(const GUID *guid, IDirectSound **out, tt::IUnknown *outer) { return ds_create(guid, out, outer, true); }
static WINAPI HRESULT tt_DirectSoundEnumerateW(DSENUMCALLBACKW cb, void *ctx) { return enumerate(0, cb, ctx); }
static WINAPI HRESULT tt_DirectSoundCaptureEnumerateW(DSENUMCALLBACKW cb, void *ctx) { return enumerate(1, cb, ctx); }
static WINAPI HRESULT tt_DirectSoundEnumerateA(DSENUMCALLBACKA cb, void *ctx)
{
    if (!cb) return DSERR_INVALIDPARAM;
    EnumA e = { cb, ctx };
    return enumerate(0, enum_a, &e);
}
static WINAPI HRESULT tt_DirectSoundCaptureEnumerateA(DSENUMCALLBACKA cb, void *ctx)
{
    if (!cb) return DSERR_INVALIDPARAM;
    EnumA e = { cb, ctx };
    return enumerate(1, enum_a, &e);
}
static HRESULT dsc_create(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer)
{
    if (!out) return DSERR_INVALIDPARAM;
    /* aggregation is refused before the result is touched (Wine's Windows-verified capture.c test_COM;
     * bug: the pointer was cleared) */
    if (outer) return DSERR_NOAGGREGATION;
    *out = nullptr;
    DSoundCapture *c = new DSoundCapture();
    HRESULT hr = c->Initialize(guid);
    if (hr != DS_OK_) { c->Release(); return hr; }
    *out = c;
    return DS_OK_;
}
static WINAPI HRESULT tt_DirectSoundCaptureCreate(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer) { return dsc_create(guid, out, outer); }
static WINAPI HRESULT tt_DirectSoundCaptureCreate8(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer) { return dsc_create(guid, out, outer); }
static WINAPI HRESULT tt_DirectSoundFullDuplexCreate(const GUID *cg, const GUID *rg, const DSCBUFFERDESC *cdesc, const DSBUFFERDESC *rdesc,
                                                     HWND hwnd, DWORD level, IDirectSoundFullDuplex **out, IDirectSoundCaptureBuffer **cbuf,
                                                     IDirectSoundBuffer **rbuf, tt::IUnknown *outer)
{
    if (!out) return DSERR_INVALIDPARAM;
    *out = nullptr;
    if (outer) return DSERR_NOAGGREGATION;
    FullDuplex *f = new FullDuplex();
    HRESULT hr = f->Initialize(cg, rg, cdesc, rdesc, hwnd, level, cbuf, rbuf);
    if (hr != DS_OK_) { f->Release(); return hr; }
    *out = f;
    return DS_OK_;
}
/* a DSDEVID_* alias -> the GUID of the device it stands for; other GUIDs come back unchanged */
static WINAPI HRESULT tt_GetDeviceID(const GUID *src, GUID *dst)
{
    if (!src || !dst) return DSERR_INVALIDPARAM;
    int flow = -1;
    if (*src == DSDEVID_DefaultPlayback || *src == DSDEVID_DefaultVoicePlayback) flow = 0;
    else if (*src == DSDEVID_DefaultCapture || *src == DSDEVID_DefaultVoiceCapture) flow = 1;
    if (flow < 0) { *dst = *src; return DS_OK_; }
    IMMDevice_ *d = nullptr;
    HRESULT hr = find_endpoint(flow, src, &d, dst);
    if (d) d->Release();
    return hr == DS_OK_ ? DS_OK_ : DSERR_NODRIVER;
}
static WINAPI HRESULT tt_ds_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_ds_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *gco_t)(const GUID *, DWORD, void *, const GUID *, void **);
    if (!out) return E_INVALIDARG;   /* DSERR_INVALIDPARAM (Wine's propset.c) */
    *out = nullptr;
    if (clsid && *clsid == CLSID_DirectSoundPrivate) return priv_class_object(iid ? *iid : GUID{}, out);
    HRESULT hr = ((gco_t)tt_builtin_lookup("ole32", "CoGetClassObject"))(clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, iid, out);
    /* a class dsound.dll does not serve: CLASS_E_CLASSNOTAVAILABLE, like every DllGetClassObject
     * (bug: REGDB_E_CLASSNOTREG from the registry lookup) */
    if (hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */) hr = (HRESULT)0x80040111;
    return hr;
}
static WINAPI HRESULT tt_ds_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("dsound", dsound, TT_X(DirectSoundCreate), TT_X(DirectSoundCreate8), TT_X(DirectSoundEnumerateA), TT_X(DirectSoundEnumerateW),
    TT_X(DirectSoundCaptureCreate), TT_X(DirectSoundCaptureCreate8), TT_X(DirectSoundCaptureEnumerateA), TT_X(DirectSoundCaptureEnumerateW),
    TT_X(DirectSoundFullDuplexCreate), TT_X(GetDeviceID), { "DllCanUnloadNow", (void *)tt_ds_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_ds_DllGetClassObject }, { "DllRegisterServer", (void *)tt_ds_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_ds_DllRegisterServer })
