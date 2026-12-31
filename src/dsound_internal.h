/* dsound_internal.h: declarations shared by the dsound*.cpp files (DirectSound, see dsound.cpp) */
#pragma once

#include "wasapi_com.h"
#include "mmcss.h"
#include "util/audio_keep.h"
#include "util/com_box.h"
#include "util/known_wait.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <math.h>
#include <mutex>
#include <string>
#include <vector>

#define TT_DS_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

/* Interfaces Titania calls on objects implemented elsewhere (WASAPI in src/audio.cpp) and the
 * interfaces it implements keep external linkage: CLAUDE.md, "Known gotchas". Layouts follow the
 * SDK's dsound.h, mmdeviceapi.h and audioclient.h. */
namespace tt_ds {
using tt_wasapi::WAVEFORMATEX;
using tt_wasapi::WAVEFORMATEXTENSIBLE;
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

/* WASAPI/MMDevAPI interfaces from canonical src/wasapi_com.h */
using IAudioClient_ = tt_wasapi::IAudioClient;
using IAudioRenderClient_ = tt_wasapi::IAudioRenderClient;
using IAudioCaptureClient_ = tt_wasapi::IAudioCaptureClient;
using IPropertyStore_ = tt_wasapi::IPropertyStore;
using IMMDevice_ = tt_wasapi::IMMDevice;
using IMMDeviceCollection_ = tt_wasapi::IMMDeviceCollection;
using IMMDeviceEnumerator_ = tt_wasapi::IMMDeviceEnumerator;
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

namespace tt_ds {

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

/* SetNotificationPositions (render and capture): validated copy of the program's array, sorted stable with
 * DSBPN_OFFSETSTOP first, then by offset; done before the device lock so the mixer never waits on the sort */
HRESULT notify_positions_sorted(DWORD count, const DSBPOSITIONNOTIFY *pos, std::vector<DSBPOSITIONNOTIFY> &out);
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
inline constexpr const GUID &KSDATAFORMAT_SUBTYPE_PCM_ = tt_wasapi::KSDATAFORMAT_SUBTYPE_PCM;
inline constexpr const GUID &KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_ = tt_wasapi::KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
inline constexpr const GUID &CLSID_MMDeviceEnumerator_ = tt_wasapi::CLSID_MMDeviceEnumerator;
inline constexpr const GUID &IID_IMMDeviceEnumerator_ = tt_wasapi::IID_IMMDeviceEnumerator;
inline constexpr const GUID &IID_IAudioClient_ = tt_wasapi::IID_IAudioClient;
inline constexpr const GUID &IID_IAudioRenderClient_ = tt_wasapi::IID_IAudioRenderClient;
inline constexpr const GUID &IID_IAudioCaptureClient_ = tt_wasapi::IID_IAudioCaptureClient;
inline constexpr const GUID &FMTID_Device_ = tt_wasapi::FMTID_Device;
inline constexpr const GUID &FMTID_AudioEndpoint_ = tt_wasapi::FMTID_AudioEndpoint;
inline constexpr const PROPERTYKEY &PKEY_Device_FriendlyName_ = tt_wasapi::PKEY_Device_FriendlyName;
inline constexpr const PROPERTYKEY &PKEY_AudioEndpoint_GUID_ = tt_wasapi::PKEY_AudioEndpoint_GUID;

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
enum SampleKind { K_U8, K_S16, K_S24, K_S32, K_F32 };
struct Fmt {
    SampleKind kind = K_S16;
    unsigned ch = 2, bytes = 2, block = 4;
    DWORD rate = 44100, mask = 3;
};
/* millibels -> linear amplitude */
inline float mb_gain(double mb) { return mb <= DSBVOLUME_MIN ? 0.0f : (float)pow(10.0, mb / 2000.0); }
typedef BOOL (WINAPI *DSENUMCALLBACKW)(GUID *guid, const WCHAR *desc, const WCHAR *module, void *ctx);
typedef BOOL (WINAPI *DSENUMCALLBACKA)(GUID *guid, const char *desc, const char *module, void *ctx);
struct EnumA { DSENUMCALLBACKA cb; void *ctx; };
/* defined in one dsound*.cpp file and used by the others */
const K32 &k32();
std::vector<BYTE> copy_format(const WAVEFORMATEX *w);
HRESULT snapshot_format(const WAVEFORMATEX *w, std::vector<BYTE> &out, bool allow_extra);
void normalize_format(std::vector<BYTE> &v);
HRESULT get_format(const std::vector<BYTE> &f, WAVEFORMATEX *out, DWORD size, DWORD *written);
bool endpoint_guid(IMMDevice_ *dev, GUID *g, WCHAR **name);
IMMDeviceEnumerator_ *enumerator();
int default_role(int flow, const GUID *want);
HRESULT find_endpoint(int flow, const GUID *want, IMMDevice_ **out, GUID *resolved);
HRESULT parse_format(const WAVEFORMATEX *w, Fmt *f);
HANDLE new_event();
HANDLE start_thread(DWORD (WINAPI *fn)(void *), void *arg);
HRESULT enumerate(int flow, DSENUMCALLBACKW cb, void *ctx);
BOOL WINAPI enum_a(GUID *guid, const WCHAR *desc, const WCHAR *module, void *ctx);
/* ------------------------------------------------------------------ effects (DSP side) */

/* the processing half of an effect object: runs in the mixer, in place on interleaved floats */
struct DmoState;
struct Device;
void fx_unpin(Device *d);
struct FxCore {
    /* the device's dsp_lock while attached to a buffer (parameter changes take it). Read with dev_lock(): another thread
     * clears it when the buffer goes, and the device stays as long as this core (pin), so a lock read just before
     * that is still a live mutex (bug: the device could be freed between the read and the lock) */
    pthread_mutex_t *lock = nullptr;
    Device *pin = nullptr;             /* the device of the first attach: one reference, dropped with the core */
    pthread_mutex_t *dev_lock() { return __atomic_load_n(&lock, __ATOMIC_ACQUIRE); }
    void set_lock(pthread_mutex_t *l) { __atomic_store_n(&lock, l, __ATOMIC_RELEASE); }
    DmoState *dmo = nullptr;           /* the effect's DMO side (effects-as-DMOs below) */
    unsigned rate = 48000, ch = 2;
    virtual void configure(unsigned r, unsigned c) = 0;   /* sizes the state; never called from the mix path */
    virtual void process(float *buf, UINT32 frames) = 0;
    virtual ~FxCore() { if (pin) fx_unpin(pin); }
};
/* a buffer's effect: its DMO types become the buffer's format (wfx), and stay while attached */
void dmo_attach(DmoState *d, const BYTE *wfx, size_t n, unsigned mix_rate);
void dmo_detach(DmoState *d);
/* the standard effects: a COM object answering IUnknown and its parameter interface */
HRESULT create_fx(const GUID &clsid, tt::IUnknown **obj, FxCore **core);
/* an application's own effect: its DMO (IMediaObject, IMediaObjectInPlace) set to the buffer's format wfx */
HRESULT app_dmo_create(const GUID &clsid, const BYTE *wfx, size_t n, tt::IUnknown **mo, tt::IUnknown **inplace);
void app_dmo_discontinuity(tt::IUnknown *mo);
void app_dmo_process(tt::IUnknown *inplace, BYTE *data, ULONG bytes);

/* ------------------------------------------------------------------ device and buffers */

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* 0-spill futex lock for hot DirectSound WINAPI methods (mirrors AudioClient::ClientLock) */
struct DsLock {
    uint32_t w = 0;   /* 0=free, 1=held, 2=contended */
    static WINAPI __attribute__((noinline, cold)) void lock_slow(uint32_t *lk)
    {
        for (int spin = 0; spin < 40; spin++) {
            uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
            if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            __builtin_ia32_pause();
        }
        for (;;) {
            if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)lk;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 2u)
                tt_futex_wait(lk, 2u, NULL);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    static WINAPI __attribute__((noinline, cold)) void unlock_wake(uint32_t *lk) { tt_futex_wake(lk, 1); }
    static WINAPI __attribute__((noinline, cold)) void nosuspend_leave_slow(void) { tt_nosuspend_leave_slow(); }
    __attribute__((always_inline)) void lock()
    {
        tt_nosuspend_enter();
        uint32_t z = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(&w);
    }
    __attribute__((always_inline)) void unlock()
    {
        if (__builtin_expect(__atomic_exchange_n(&w, 0u, __ATOMIC_RELEASE) != 1u, 0))
            unlock_wake(&w);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (--tt_nosuspend == 0) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                nosuspend_leave_slow();
        }
    }
};
struct DsGuard {
    DsLock &l;
    __attribute__((always_inline)) explicit DsGuard(DsLock &m) : l(m) { l.lock(); }
    __attribute__((always_inline)) ~DsGuard() { l.unlock(); }
    DsGuard(const DsGuard &) = delete;
    DsGuard &operator=(const DsGuard &) = delete;
};

struct Shared {   /* sound data shared by a buffer and its duplicates */
    LONG refs = 1;
    BYTE *mem = nullptr;
    DWORD len = 0;
    LONG locked = 0;   /* bytes locked and not yet unlocked */
    struct Region { DWORD off, bytes; };
    Region inline_regions[4];                    /* fast inline storage (0-spill Lock/Unlock) */
    uint32_t n_inline = 0;
    std::vector<Region> extra_regions;           /* overflow beyond 4 simultaneous locks */
    ~Shared() { free(mem); }
};
/* Host-refcounted COM owner for an effect slot: pinned under dev->lock so GetObjectInPath / Play
 * can drop dev->lock before calling guest COM AddRef/QI/Discontinuity without a spin-barrier. */
struct FxBox {
    LONG refs = 1;
    tt::IUnknown *obj = nullptr;
    FxCore *core = nullptr;
    tt::IUnknown *inplace = nullptr;
    FxBox(tt::IUnknown *o, FxCore *c, tt::IUnknown *ip) : obj(o), core(c), inplace(ip) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            FxCore *c = core;
            tt::IUnknown *ip = inplace;
            tt::IUnknown *ob = obj;
            if (c && c->dmo) dmo_detach(c->dmo);
            delete this;
            if (!c) {
                tt_program_call prog;
                tt::UnwindUndo ob_undo(ob, [](void *p) { if (p) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (ip) tt::com_release_safe(ip);
                ob_undo.end();
                if (ob) tt::com_release_safe(ob);
            } else {
                tt_program_call prog;
                if (ip) ip->Release();
                if (ob) ob->Release();
            }
        }
    }
};
struct FxRef {
    FxBox *b = nullptr;
    FxRef() = default;
    explicit FxRef(FxBox *p) : b(p) {}
    FxRef(const FxRef &o) : b(o.b) { if (b) b->pin(); }
    FxRef(FxRef &&o) noexcept : b(o.b) { o.b = nullptr; }
    FxRef &operator=(const FxRef &o) { if (this != &o) { if (o.b) o.b->pin(); reset(); b = o.b; } return *this; }
    FxRef &operator=(FxRef &&o) noexcept { if (this != &o) { reset(); b = o.b; o.b = nullptr; } return *this; }
    ~FxRef() { reset(); }
    void reset() { FxBox *old = b; b = nullptr; if (old) old->unpin(); }
    explicit operator bool() const { return b != nullptr; }
    FxBox *operator->() const { return b; }
};
/* a standard effect (core) or an application's DMO (inplace: its IMediaObjectInPlace, obj its IMediaObject) */
struct FxSlot {
    GUID clsid;
    FxRef box;
    tt::IUnknown *obj() const { return box ? box->obj : nullptr; }
    FxCore *core() const { return box ? box->core : nullptr; }
    tt::IUnknown *inplace() const { return box ? box->inplace : nullptr; }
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
struct Listener {
    DS3DLISTENER cur, pend;
    bool dirty = false;
    bool basis_dirty = true;
    V3 front = { 0, 0, 1 }, right = { 1, 0, 0 };
    void update_basis()
    {
        front = norm(v3(cur.vOrientFront));
        V3 top = v3(cur.vOrientTop);
        top = norm(top - front * dot(top, front));
        right = cross(top, front);
        basis_dirty = false;
    }
};
class Buffer;
class CaptureBuffer;

const DS3DLISTENER default_listener = { sizeof(DS3DLISTENER), { 0, 0, 0 }, { 0, 0, 0 }, { 0, 0, 1 }, { 0, 1, 0 }, 1.0f, 1.0f, 1.0f };
/* an application effect run by the mixer with the device lock dropped: up to two pieces (a wrap) of b's fxdata */
struct FxJob { Buffer *b; uint32_t gen; uint64_t frames; BYTE *p[2]; ULONG bytes[2]; };
/* 3D/2D matrix + step recalc run off Device::lock by the mixer thread */
struct RecalcJob {
    Buffer *b;
    DS3DBUFFER cur3d;
    LONG vol, pan;
    DWORD freq, flags;
    Fmt fmt;
    bool primary, is3d;
    float mat[MAX_CH][MAX_CH];
    uint64_t step;
    float doppler;
};

const DS3DBUFFER default_3d = { sizeof(DS3DBUFFER), { 0, 0, 0 }, { 0, 0, 0 }, 360, 360, { 0, 0, 1 }, 0, 1.0f, DS3D_DEFAULTMAXDISTANCE, DS3DMODE_NORMAL };

struct Device {
    LONG refs = 1;
    DsLock lock;
    bool ds8 = false, dead = false, self_shutdown = false;
    GUID guid = {};
    IAudioClient_ *client = nullptr;
    IAudioRenderClient_ *render = nullptr;
    tt::AudioKeep keep;              /* when the device goes away */
    bool rests = false;              /* lock: nothing has played for 2 s, the mixer writes no silence any more; Play sets event */
    bool lead_in = false;            /* the mixer's: after a rest silence first, until the server has as much ahead as a mixer that never rested keeps there:
                                      * the cursors run as always, and the first quantum of the sound is whole */
    bool watched = false;            /* lock: a program read the cursor of the stopped primary buffer, which runs with the mixer: no rest for 2 s more */
    UINT32 silent = 0;               /* the mixer's: frames mixed since something played */
    UINT32 held = 0;                 /* the last padding(): what the device had when it went away */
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
    std::vector<HANDLE> pend;        /* notification events to signal after the lock is dropped (pre-reserved >= 64) */
    unsigned npend = 0;
    std::vector<RecalcJob> recalc_jobs;   /* pre-reserved scratch for off-lock 3D recalc on the mixer thread */
    UINT64 mixed = 0;                /* device frames mixed */
    UINT64 step_at = 0, step_time = 0, played = 0;   /* lag(): what the server had taken, since when (QPC), and what lag() said last */
    std::vector<FxJob> fx_jobs;      /* reserved by SetFX (one per buffer with application effects), never grown by the mixer */
    uint32_t fx_inflight = 0;        /* atomic/futex, set under the lock: the mixer uses fx_jobs, mix_jobs and their buffers' fx/fxdata unlocked; 2: and SetFX waits for it */
    Buffer *mix_jobs = nullptr;      /* the buffers of the pass (Buffer::mix_next), pinned until drop_jobs: the mixer's */
    Buffer *fx_drop_head = nullptr;  /* intrusive list of fx_jobs buffers handed from at_end fx_host_unwind to fx_guest_unwind */
    pthread_mutex_t dsp_lock = PTHREAD_MUTEX_INITIALIZER;   /* the state and parameters of the standard effects (FxCore::lock); after lock */

    Device() { for (float &m : master) m = 1.0f; lis.cur = lis.pend = default_listener; lis.update_basis(); }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release();
    HRESULT open(IMMDevice_ *dev, int role);   /* role: default_role(), of the GUID it was found by */
    inline __attribute__((always_inline)) UINT32 padding()   /* frames the device has not played yet (lock held) */
    {
        UINT32 pad;
        if (!client || dead) return 0;
        if (client->GetCurrentPadding(&pad) == S_OK) held = pad;
        return held;
    }
    WINAPI TT_NOSP __attribute__((optimize("no-devirtualize-speculatively"))) uint64_t lag(); /* frames mixed, but not yet played (lock held) */
    void renew(bool lost, UINT32 left);   /* the mixer thread, unlocked; left: held */
    void shutdown();
    void mix_pass(float *out, UINT32 frames);   /* lock held; dropped while it mixes */
    void recalc_stale_unlocked(std::vector<Buffer *> &drop_pins);   /* lock held; computes 3D math off-lock */
    bool sounds() const;              /* lock held: does a buffer play? */
    void run_app_fx(UINT32 frames);   /* lock held; dropped while the DMOs run */
    void drop_jobs();                 /* unlocked: the pass is over */
    void queue_event(HANDLE h)
    {
        if (!h) return;
        if (pend.size() < pend.capacity() || tt::try_vec_grow(pend, pend.size() + 1)) {
            pend.push_back(h);
            npend = (unsigned)pend.size();
            return;
        }
        k32().SetEvent(h);
    }
    void take_events_locked(std::vector<HANDLE> &out)
    {
        out.clear();
        if (pend.empty()) return;
        out.swap(pend);
        npend = 0;
    }
    void flush_events()   /* lock held by the caller: swaps, then signals unlocked */
    {
        if (pend.empty()) return;
        std::vector<HANDLE> hs;
        hs.swap(pend);
        npend = 0;
        lock.unlock();
        for (HANDLE h : hs) k32().SetEvent(h);
        lock.lock();
        if (pend.empty()) { hs.clear(); pend.swap(hs); }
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
/* 3D vector helpers live above struct Listener */
inline ULONG dec_ref_cas(LONG &ref, bool *hit_zero)
{
    LONG r = __atomic_load_n(&ref, __ATOMIC_ACQUIRE);
    for (;;) {
        if (r <= 0) { *hit_zero = false; return 0; }
        if (__atomic_compare_exchange_n(&ref, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            *hit_zero = (r == 1);
            return (ULONG)(r - 1);
        }
    }
}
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
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);
        if (zero) o_->iface_down();
        return r;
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
    struct { uint64_t frames, step; } steps[8] = {};   /* with which step the last device frames were mixed, newest first */
    float mat[MAX_CH][MAX_CH];      /* [device channel][source channel] */
    uint32_t cur_gen = 0;           /* bumped when the program stops or moves the buffer: a pass under way leaves its cursor alone */
    Buffer *mix_next = nullptr;     /* Device::mix_jobs */
    Buffer *fx_drop_next = nullptr; /* Device::fx_drop_head */
    LONG pins = 0;                  /* the mixer's own references in ifaces_ (only its thread uses this) */
    /* the pass: mix_begin to mix_end (running); next: where pos will be after it */
    struct { const BYTE *mem; uint64_t start, step, end, adv, next; float mat[MAX_CH][MAX_CH]; uint32_t gen; bool looping, ended, running; } mx = {};
    float doppler = 1.0f;
    DS3DBUFFER cur3d = default_3d, pend3d = default_3d;
    bool dirty3d = false;
    bool stale3d = false;           /* the listener changed: recalc before the next pass */
    std::vector<DSBPOSITIONNOTIFY> notifies;   /* sorted, DSBPN_OFFSETSTOP first */
    std::vector<FxSlot> fx;
    BYTE *fxdata = nullptr;            /* application effects: the processed copy of the data the mixer reads */
    uint64_t fx_start = 0, fx_count = 0;   /* frames of fxdata processed from fx_start on (wrapping) */
    uint64_t fx_pending = 0;               /* frames after those the mixer is processing unlocked */
    uint32_t fx_gen = 0;                   /* bumped when fxdata's processed frames go stale (Play, Unlock): drops pending ones */
    DsLock fx_lock;   /* SetFX vs Play: fx stays put while Play calls its DMOs
                       * outside the device lock; taken before dev->lock */
    Notify notify_if{ this };
    Buffer3D b3d_if{ this };
    Listener3D lis_if{ this };
    KsProps<Buffer> ks_if{ this };

    Buffer(Device *d, bool prim) : dev(d), primary(prim) { d->addref(); memset(mat, 0, sizeof mat); }
    ~Buffer()
    {
        if (!fx.empty()) {   /* under the effects' lock: a parameter change in progress on another thread ends first */
            tt::ScopedLock l(dev->dsp_lock);
            for (FxSlot &s : fx) if (s.core()) s.core()->set_lock(nullptr);
        }
        fx.clear();
        tt_heap_free(fxdata);
        if (data && !__atomic_sub_fetch(&data->refs, 1, __ATOMIC_ACQ_REL)) delete data;
        dev->release();
    }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    bool iface_try_up()   /* not once it reached 0: the buffer is being deleted */
    {
        LONG v = __atomic_load_n(&ifaces_, __ATOMIC_RELAXED);
        while (v > 0) if (__atomic_compare_exchange_n(&ifaces_, &v, v + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
        return false;
    }
    WINAPI void iface_down();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    DWORD nframes() const { return data ? data->len / fmt.block : 0; }
    bool is3d() const { return (flags & DSBCAPS_CTRL3D) && cur3d.dwMode != DS3DMODE_DISABLE; }
    void recalc();                       /* device lock held */
    uint64_t fx_need(UINT32 frames) const   /* source frames mixing `frames` device frames reads (resampler lookahead) */
    {
        return step == ONE ? frames : (((uint64_t)frames * step + (pos & 0xFFFFFFFFu)) >> 32) + 3;
    }
    uint64_t app_fx_want(uint64_t need);          /* device lock held */
    bool app_fx_queue(uint64_t need, FxJob &j);   /* device lock held */
    WINAPI __attribute__((noinline, cold)) void app_fx_trim(DWORD off, DWORD bytes);     /* device lock held */
    WINAPI TT_NOSP DWORD play_cursor_locked();
    inline __attribute__((always_inline)) DWORD write_cursor_locked() const
    {
        return (DWORD)((mx.running && playing && cur_gen == mx.gen ? mx.next : pos) >> 32);
    }
    WINAPI TT_NOSP void stop_locked(bool to_play_cursor);
    bool mix_begin(UINT32 frames);                /* device lock held */
    void mix_run(float *acc, UINT32 frames);
    void mix_end(UINT32 frames);                  /* device lock held */
    HRESULT alloc_primary(const Fmt &nf)   /* the primary buffer's memory: 100 ms of its format, silent */
    {
        /* its size stays what it was first, whatever SetFormat sets later (Windows; Wine's ds3d.c) */
        DWORD n = data && data->len ? data->len : nf.rate / 10 * nf.block;
        if (!n) n = nf.block;
        if (!data || !data->mem) {
            BYTE *mem = (BYTE *)malloc(n);
            if (!mem) return DSERR_OUTOFMEMORY;
            if (!data) {
                data = new (std::nothrow) Shared();
                if (!data) { free(mem); return DSERR_OUTOFMEMORY; }
            }
            data->mem = mem; data->len = n;
        }
        /* reused, never reallocated: a DSSCL_WRITEPRIMARY app may still hold a Lock() pointer (bug: freed under it) */
        memset(data->mem, nf.kind == K_U8 ? 0x80 : 0, n);
        fmt = nf;
        pos = 0;
        return DS_OK_;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    void addref_internal() { if (__atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL) == 1) iface_up(); }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);   /* the primary buffer's count stops at 0 (it belongs to the device) */
        if (zero) iface_down();
        return r;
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
/* Reference counting as dsound does it: IDirectSound/IDirectSound8 share one count, IUnknown has its
 * own (Wine's Windows-verified dsound8.c), and the object lives while any interface has references.
 * Inside a full-duplex object the counts feed the duplex object's instead, and IUnknown is its. */
class FullDuplex;
void duplex_iface_up(FullDuplex *f);
void duplex_iface_down(FullDuplex *f);
tt::IUnknown *duplex_unknown(FullDuplex *f);
HRESULT duplex_qi(FullDuplex *f, const GUID &iid, void **out);

struct DsMtaCookieNode {
    void *cookie;
    DsMtaCookieNode *next;
};
inline DsMtaCookieNode *g_ds_retired_mta_cookies = nullptr;
inline void ds_drain_retired_mta_cookies(void);
inline tt_retire_drain_hook g_ds_mta_drain_hook = { ds_drain_retired_mta_cookies, nullptr, 0u, 0u };
inline void ds_retire_mta_cookie_list(DsMtaCookieNode *list)
{
    if (!list) return;
    DsMtaCookieNode *tail = list;
    while (tail->next) tail = tail->next;
    DsMtaCookieNode *h = __atomic_load_n(&g_ds_retired_mta_cookies, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_ds_retired_mta_cookies, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ds_mta_drain_hook);
}
inline void ds_retire_mta_cookie_push(DsMtaCookieNode *node)
{
    DsMtaCookieNode *h = __atomic_load_n(&g_ds_retired_mta_cookies, __ATOMIC_RELAXED);
    do { node->next = h; }
    while (!__atomic_compare_exchange_n(&g_ds_retired_mta_cookies, &h, node, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ds_mta_drain_hook);
}
inline void ds_drain_retired_mta_list(void *p)
{
    auto *list = static_cast<DsMtaCookieNode *>(p);
    if (!list) return;
    typedef HRESULT (WINAPI *dec_t)(void *);
    auto dec = (dec_t)TT_DS_CACHED_BUILTIN_("ole32", "CoDecrementMTAUsage");
    while (list) {
        DsMtaCookieNode *cur = list;
        list = cur->next;
        cur->next = nullptr;
        void *c = cur->cookie;
        delete cur;
        if (dec && c) {
            tt::UnwindUndo rest(list, [](void *q) { ds_retire_mta_cookie_list(static_cast<DsMtaCookieNode *>(q)); }, /*at_end=*/true);
            dec(c);
            rest.end();
        }
    }
}
inline void ds_drain_retired_mta_cookies(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_ds_retired_mta_cookies, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ds_mta_drain_hook);
        return;
    }
    DsMtaCookieNode *list = __atomic_exchange_n(&g_ds_retired_mta_cookies, (DsMtaCookieNode *)nullptr, __ATOMIC_ACQ_REL);
    ds_drain_retired_mta_list(list);
}
inline void ds_retire_mta_cookie_cb(void *p)
{
    if (p) ds_retire_mta_cookie_push(static_cast<DsMtaCookieNode *>(p));
}

class DSound final : public IDirectSound {
    LONG ref_ = 1, ifaces_ = 1;
    TearOff<tt::IUnknown, DSound> unk_{ this };
public:
    Device *dev = nullptr;
    bool ds8;
    FullDuplex *owner = nullptr;   /* part of a full-duplex object: no counts of its own */
    explicit DSound(bool v8, FullDuplex *fd = nullptr) : ds8(v8), owner(fd) { if (fd) ref_ = ifaces_ = 0; }
    void *mta_cookie = nullptr;
    WINAPI __attribute__((noinline, cold)) void iface_up_slow();
    WINAPI __attribute__((noinline, cold)) void iface_down_slow();
    void iface_up() { if (owner) iface_up_slow(); else __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { if (owner) iface_down_slow(); else if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) iface_down_slow(); }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);
        if (zero) iface_down();
        return r;
    }
    ~DSound()
    {
        ds_drain_retired_mta_cookies();
        void *cookie = mta_cookie;
        mta_cookie = nullptr;
        auto drop_mta = [](void *c) {
            if (!c) return;
            typedef HRESULT (WINAPI *dec_t)(void *);
            if (auto dec = (dec_t)TT_DS_CACHED_BUILTIN_("ole32", "CoDecrementMTAUsage")) dec(c);
        };
        DsMtaCookieNode *node = cookie ? new (std::nothrow) DsMtaCookieNode{ cookie, nullptr } : nullptr;
        if (node) tt_retire_drain_register(&g_ds_mta_drain_hook);
        /* Keep implicit MTA alive until mixer shutdown and buffer/device release complete (SIB-MTA-5). */
        tt::UnwindUndo undo_mta(node, ds_retire_mta_cookie_cb, /*at_end=*/true);
        tt::UnwindUndo undo_mta_oom((!node && cookie) ? cookie : nullptr, +drop_mta);
        if (dev) {
            dev->shutdown();
            dev->lock.lock();
            for (Buffer *b : dev->buffers) b->playing = false;
            Buffer *p = dev->primary;
            if (p) p->playing = false;
            dev->primary = nullptr;
            dev->lock.unlock();
            if (p) p->iface_down();   /* drop DSound's owner ref; caller refs keep p and p->dev alive */
            dev->release();
        }
        if (node) {
            {
                tt::NoStop ns;
                undo_mta.end();
                ds_retire_mta_cookie_push(node);
            }
            ds_drain_retired_mta_cookies();
        } else {
            undo_mta_oom.end();
            drop_mta(cookie);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IDirectSound || (ds8 && *piid == IID_IDirectSound8)) { AddRef(); *out = this; return S_OK; }
        if (*piid == IID_IUnknown) { tt::IUnknown *u = owner ? duplex_unknown(owner) : &unk_; u->AddRef(); *out = u; return S_OK; }
        if (owner) return duplex_qi(owner, *piid, out);   /* the duplex object's other interfaces */
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateSoundBuffer(const DSBUFFERDESC *desc, IDirectSoundBuffer **out, tt::IUnknown *outer) override;
    HRESULT WINAPI GetCaps(DSCAPS *caps) override;
    HRESULT WINAPI DuplicateSoundBuffer(IDirectSoundBuffer *src, IDirectSoundBuffer **out) override;
    HRESULT WINAPI SetCooperativeLevel(HWND hwnd, DWORD level) override;
    HRESULT WINAPI Compact() override
    {
        if (!dev) return DSERR_UNINITIALIZED;
        DsGuard l(dev->lock);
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
} // namespace tt_ds

#undef TT_DS_CACHED_BUILTIN_
