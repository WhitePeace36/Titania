/*
 * The handle table and device lock of a video device manager, shared by Media Foundation's DXGI
 * device manager (IMFDXGIDeviceManager, src/mfdxgi.cpp) and DXVA2's Direct3D 9 device manager
 * (IDirect3DDeviceManager9, src/dxva2.cpp). In both, handles are 1-based indexes; ResetDevice
 * invalidates every open handle (its holder closes it and opens a new one) and drops all locks; any
 * thread may unlock. The lock owner differs: the DXGI manager is locked by a thread (on as many of its
 * handles as it likes), the D3D9 manager by one handle (a second lock fails or waits even on the same
 * thread). The D3D9 manager also keeps a saved state per handle (UnlockDevice save_state), handed back
 * by the next lock. The error codes are the same values in both APIs (MF_E_DXGI_* = DXVA2_E_*).
 */
#pragma once
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <vector>

class VideoDeviceHandles {
    struct DevBox {
        LONG refs = 1;
        tt::IUnknown *p;
        explicit DevBox(tt::IUnknown *u) : p(u) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t unlocked_ = PTHREAD_COND_INITIALIZER;
    DevBox *device_ = nullptr;
    struct Slot { unsigned flags; tt::IUnknown *state; tt::IUnknown *retired_state; uint64_t gen; uint64_t lock_gen; };   /* flags: H_*, 0 = free; state: saved by unlock */
    std::vector<Slot> handles_;        /* handle i+1 */
    uint64_t next_gen_ = 0;
    unsigned locks_ = 0;               /* handles locked by locking_tid_ (at most 1 per handle) */
    DWORD locking_tid_ = 0;
    bool has_retired_ = false;
    const bool per_handle_;

    Slot *handle(HANDLE h);
    void unlock_handle(Slot *s);
public:
    static constexpr HRESULT E_NOT_INITIALIZED = (HRESULT)0x80041000, E_NEW_VIDEO_DEVICE = (HRESULT)0x80041001,
        E_VIDEO_DEVICE_LOCKED = (HRESULT)0x80041002, E_HANDLE_INVALID = (HRESULT)0x80070006;
    explicit VideoDeviceHandles(bool per_handle) : per_handle_(per_handle) {}
    VideoDeviceHandles(const VideoDeviceHandles &) = delete;
    ~VideoDeviceHandles();
    HRESULT open(HANDLE *h);
    HRESULT close(HANDLE h);
    HRESULT test(HANDLE h);
    HRESULT device(HANDLE h, tt::IUnknown **dev);   /* the device, referenced, for GetVideoService */
    /* *state (when given): the state saved by the last unlock of h, for the caller to apply and release */
    HRESULT lock(HANDLE h, BOOL block, const GUID &iid, void **out, tt::IUnknown **state = nullptr);
    /* E_HANDLE_INVALID, E_INVALIDARG when not locked; on success keeps state (may be null) for the next lock */
    HRESULT unlock(HANDLE h, tt::IUnknown *state = nullptr);
    /* Host-only unlock for at_end=true UnwindUndo (PlainLock only; retires any saved state without calling guest COM) */
    void unlock_at_end(HANDLE h);
    /* Releases states retired by unlock_at_end outside tt_unwind_ending/tt_nosuspend */
    void drain_retired();
    void reset(tt::IUnknown *dev);                  /* takes over the caller's reference */
};
