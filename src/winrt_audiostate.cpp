/*
 * windows.media.mediacontrol: the audio state monitor (audiostatemonitorapi.h, Windows 11):
 * Create{Render,Capture}AudioStateMonitor[ForCategory[AndDeviceRole|AndDeviceId]] hand out an IAudioStateMonitor
 * that reports the sound level the system's audio policy leaves a stream category (muted, ducked "low", full) and
 * calls the registered callbacks when it changes. Titania applies no per-category policy (no ducking, no muting of
 * background categories), so the level is Full for every monitor and never changes.
 */
#include "com.h"
#include <new>
#include <pthread.h>
#include <vector>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* interfaces programs call on objects of ours: named namespace, not anonymous (GCC IPA devirtualization) */
namespace tt_audiostate {

TT_GUID(IID_IAudioStateMonitor, 0x63BD8738, 0xE30D, 0x4C77, 0xBF, 0x5C, 0x83, 0x4E, 0x87, 0xC6, 0x57, 0xE2);

enum : int { SOUND_LEVEL_MUTED = 0, SOUND_LEVEL_LOW = 1, SOUND_LEVEL_FULL = 2 };   /* AudioStateMonitorSoundLevel */

struct IAudioStateMonitor : tt::IUnknown {
    virtual HRESULT WINAPI RegisterCallback(void *callback, void *context, LONGLONG *registration) = 0;
    virtual void WINAPI UnregisterCallback(LONGLONG registration) = 0;
    virtual int WINAPI GetSoundLevel() = 0;
};

class AudioStateMonitor final : public tt::Com<AudioStateMonitor, IAudioStateMonitor> {
    struct Reg { LONGLONG id; void *callback, *context; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Reg> regs_;
    LONGLONG next_id_ = 1;
public:
    ~AudioStateMonitor() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAudioStateMonitor }); }
    HRESULT WINAPI RegisterCallback(void *callback, void *context, LONGLONG *registration) override
    {
        if (!registration || !tt_mem_writable(registration, sizeof *registration)) return E_POINTER;
        LONGLONG zero = 0;
        memcpy(registration, &zero, sizeof zero);   /* LONGLONG at 4 mod 8 from i386 callers */
        if (!callback) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        LONGLONG id = next_id_++;
        regs_.push_back({ id, callback, context });
        pthread_mutex_unlock(&lock_);
        memcpy(registration, &id, sizeof id);
        return S_OK;
    }
    void WINAPI UnregisterCallback(LONGLONG registration) override
    {
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < regs_.size(); i++)
            if (regs_[i].id == registration) { regs_.erase(regs_.begin() + (ptrdiff_t)i); break; }
        pthread_mutex_unlock(&lock_);
    }
    int WINAPI GetSoundLevel() override { return SOUND_LEVEL_FULL; }
};

HRESULT create(void **out)
{
    /* Win11 26100 dereferences out directly (*out = nullptr) without a NULL check. */
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        ULONG_PTR info[2] = { 1, (ULONG_PTR)out };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return E_POINTER;
    }
    *out = nullptr;
    AudioStateMonitor *m = new (std::nothrow) AudioStateMonitor();
    if (!m) return E_OUTOFMEMORY;
    *out = static_cast<IAudioStateMonitor *>(m);
    return S_OK;
}

HRESULT create_checked(int category, int role, const WCHAR *device_id, bool want_id, void **out)
{
    (void)category; (void)role;
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        ULONG_PTR info[2] = { 1, (ULONG_PTR)out };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return E_POINTER;
    }
    *out = nullptr;
    /* Win11 26100 accepts any category/role and NULL device_id (default endpoint), while empty L"" -> E_OUTOFMEMORY. */
    if (want_id && device_id) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(device_id, 4096, &len)) {
            ULONG_PTR info[2] = { 0, (ULONG_PTR)device_id };
            tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
            return E_POINTER;
        }
        if (!len) return E_OUTOFMEMORY;
    }
    return create(out);
}

} // namespace tt_audiostate

using namespace tt_audiostate;

static WINAPI HRESULT tt_CreateRenderAudioStateMonitor(void **out) { return create(out); }
static WINAPI HRESULT tt_CreateRenderAudioStateMonitorForCategory(int category, void **out)
{ return create_checked(category, 0, nullptr, false, out); }
static WINAPI HRESULT tt_CreateRenderAudioStateMonitorForCategoryAndDeviceRole(int category, int role, void **out)
{ return create_checked(category, role, nullptr, false, out); }
static WINAPI HRESULT tt_CreateRenderAudioStateMonitorForCategoryAndDeviceId(int category, const WCHAR *device_id, void **out)
{ return create_checked(category, 0, device_id, true, out); }
static WINAPI HRESULT tt_CreateCaptureAudioStateMonitor(void **out) { return create(out); }
static WINAPI HRESULT tt_CreateCaptureAudioStateMonitorForCategory(int category, void **out)
{ return create_checked(category, 0, nullptr, false, out); }
static WINAPI HRESULT tt_CreateCaptureAudioStateMonitorForCategoryAndDeviceRole(int category, int role, void **out)
{ return create_checked(category, role, nullptr, false, out); }
static WINAPI HRESULT tt_CreateCaptureAudioStateMonitorForCategoryAndDeviceId(int category, const WCHAR *device_id, void **out)
{ return create_checked(category, 0, device_id, true, out); }

TT_EXPORTS("windows.media.mediacontrol", windows_media_mediacontrol_audiostate,
    TT_X(CreateRenderAudioStateMonitor), TT_X(CreateRenderAudioStateMonitorForCategory),
    TT_X(CreateRenderAudioStateMonitorForCategoryAndDeviceRole), TT_X(CreateRenderAudioStateMonitorForCategoryAndDeviceId),
    TT_X(CreateCaptureAudioStateMonitor), TT_X(CreateCaptureAudioStateMonitorForCategory),
    TT_X(CreateCaptureAudioStateMonitorForCategoryAndDeviceRole), TT_X(CreateCaptureAudioStateMonitorForCategoryAndDeviceId))
