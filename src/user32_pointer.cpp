/*
 * user32_pointer.cpp: Windows 8/10 Pointer, Touch, Pen, Gesture, and Synthetic Pointer Input APIs.
 *
 * One bounded, thread-safe pointer frame/history engine backs:
 *  - GetPointerType, GetPointerInfo*, GetPointerTouchInfo*, GetPointerPenInfo*,
 *    GetPointerFrame*, GetPointer*History, GetPointerCursorId, GetPointerInputTransform,
 *    GetRawPointerDeviceData, SkipPointerFrameMessages
 *  - GetPointerDevices, GetPointerDevice, GetPointerDeviceProperties,
 *    GetPointerDeviceRects, GetPointerDeviceCursors, RegisterPointerDeviceNotifications
 *  - EnableMouseInPointer, IsMouseInPointerEnabled
 *  - InitializeTouchInjection, InjectTouchInput
 *  - CreateSyntheticPointerDevice, CreateSyntheticPointerDevice2,
 *    InjectSyntheticPointerInput, DestroySyntheticPointerDevice
 *  - RegisterTouchWindow, UnregisterTouchWindow, IsTouchWindow,
 *    GetTouchInputInfo, CloseTouchInputHandle
 *  - SetGestureConfig, GetGestureConfig, GetGestureInfo, GetGestureExtraArgs, CloseGestureInfoHandle
 *  - WindowFromPhysicalPoint
 */
#include "user32_internal.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <stddef.h>
#include <string.h>
#include <unordered_map>

#define TT_NOSP __attribute__((no_stack_protector))

namespace {

/* ---- Win32 constants ---- */
constexpr DWORD PT_POINTER_  = 1;
constexpr DWORD PT_TOUCH_    = 2;
constexpr DWORD PT_PEN_      = 3;
constexpr DWORD PT_MOUSE_    = 4;
constexpr DWORD PT_TOUCHPAD_ = 5;

constexpr DWORD POINTER_FLAG_NEW_         = 0x00000001u;
constexpr DWORD POINTER_FLAG_INRANGE_     = 0x00000002u;
constexpr DWORD POINTER_FLAG_INCONTACT_   = 0x00000004u;
constexpr DWORD POINTER_FLAG_PRIMARY_     = 0x00002000u;
constexpr DWORD POINTER_FLAG_CANCELED_    = 0x00008000u;
constexpr DWORD POINTER_FLAG_DOWN_        = 0x00010000u;
constexpr DWORD POINTER_FLAG_UPDATE_      = 0x00020000u;
constexpr DWORD POINTER_FLAG_UP_          = 0x00040000u;

constexpr DWORD TOUCH_MASK_CONTACTAREA_   = 0x00000001u;
constexpr DWORD TOUCH_MASK_ORIENTATION_   = 0x00000002u;
constexpr DWORD PEN_FLAG_BARREL_          = 0x00000001u;
constexpr DWORD PEN_FLAG_INVERTED_        = 0x00000002u;
constexpr DWORD PEN_FLAG_ERASER_          = 0x00000004u;
constexpr DWORD PEN_MASK_PRESSURE_        = 0x00000001u;
constexpr DWORD PEN_MASK_ROTATION_        = 0x00000002u;
constexpr DWORD PEN_MASK_TILT_X_          = 0x00000004u;
constexpr DWORD PEN_MASK_TILT_Y_          = 0x00000008u;

constexpr DWORD TOUCH_FEEDBACK_DEFAULT_   = 1;
constexpr DWORD TOUCH_FEEDBACK_INDIRECT_  = 2;
constexpr DWORD TOUCH_FEEDBACK_NONE_      = 3;

constexpr DWORD POINTER_FEEDBACK_DEFAULT_  = 1;
constexpr DWORD POINTER_FEEDBACK_INDIRECT_ = 2;
constexpr DWORD POINTER_FEEDBACK_NONE_     = 3;

constexpr DWORD SDCO_PHYSICAL_SIZE_         = 0x00000001u;
constexpr DWORD SDCO_TOUCHPAD_GESTURE_ONLY_ = 0x00000002u;

constexpr DWORD POINTER_DEVICE_TYPE_EXTERNAL_PEN_ = 2;
constexpr DWORD POINTER_DEVICE_TYPE_TOUCH_        = 3;
constexpr DWORD POINTER_DEVICE_TYPE_TOUCH_PAD_    = 4;

constexpr DWORD POINTER_DEVICE_CURSOR_TYPE_TIP_    = 1;
constexpr DWORD POINTER_DEVICE_CURSOR_TYPE_ERASER_ = 2;

constexpr DWORD TOUCHEVENTF_MOVE_    = 0x0001u;
constexpr DWORD TOUCHEVENTF_DOWN_    = 0x0002u;
constexpr DWORD TOUCHEVENTF_UP_      = 0x0004u;
constexpr DWORD TOUCHEVENTF_INRANGE_ = 0x0008u;
constexpr DWORD TOUCHEVENTF_PRIMARY_ = 0x0010u;

constexpr DWORD TOUCHINPUTMASKF_TIMEFROMSYSTEM_ = 0x0001u;
constexpr DWORD TOUCHINPUTMASKF_CONTACTAREA_    = 0x0004u;

constexpr UINT WM_POINTERDEVICECHANGE_ = 0x0238;
constexpr UINT WM_TOUCH_               = 0x0240;
constexpr UINT WM_NCPOINTERUPDATE_     = 0x0241;
constexpr UINT WM_POINTERUPDATE_       = 0x0245;
constexpr UINT WM_POINTERDOWN_         = 0x0246;
constexpr UINT WM_POINTERUP_           = 0x0247;
constexpr UINT WM_POINTERENTER_        = 0x0249;
constexpr UINT WM_POINTERLEAVE_        = 0x024A;
constexpr UINT WM_POINTERHWHEEL_       = 0x024F;
constexpr DWORD PDC_ARRIVAL_           = 0x0001u;
constexpr DWORD PDC_REMOVAL_           = 0x0002u;

constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD ERROR_NOT_READY_           = 21;
constexpr UINT32 MAX_TOUCH_COUNT_          = 256;
constexpr UINT32 MAX_TOUCHPAD_COUNT_       = 5;
constexpr size_t MAX_TOUCH_HANDLES         = 16384;   /* more than a queue holds: a waiting WM_TOUCH keeps its data */
static_assert(MAX_TOUCH_HANDLES > QINPUT_MAX);
constexpr int HIMETRIC_PER_INCH            = 2540;
constexpr uint8_t TOUCH_REGISTERED         = 0x80;   /* tt_window.touch: registered, plus TWF_* flags */

/* ---- Exact Windows ABI structs (UINT64 is 8-byte aligned on Windows i386!) ---- */
struct POINTER_INFO_ {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    int32_t InputData;
    DWORD dwKeyStates;
    alignas(8) uint64_t PerformanceCount;
    DWORD ButtonChangeType;
};
static_assert(sizeof(POINTER_INFO_) == (TT_64 ? 96 : 88), "POINTER_INFO size");
static_assert(offsetof(POINTER_INFO_, sourceDevice) == 16, "POINTER_INFO.sourceDevice");
static_assert(offsetof(POINTER_INFO_, ptPixelLocation) == (TT_64 ? 32 : 24), "POINTER_INFO.ptPixelLocation");
static_assert(offsetof(POINTER_INFO_, dwTime) == (TT_64 ? 64 : 56), "POINTER_INFO.dwTime");
static_assert(offsetof(POINTER_INFO_, PerformanceCount) == (TT_64 ? 80 : 72), "POINTER_INFO.PerformanceCount");
static_assert(offsetof(POINTER_INFO_, ButtonChangeType) == (TT_64 ? 88 : 80), "POINTER_INFO.ButtonChangeType");

struct POINTER_TOUCH_INFO_ {
    POINTER_INFO_ pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
};
static_assert(sizeof(POINTER_TOUCH_INFO_) == (TT_64 ? 144 : 136), "POINTER_TOUCH_INFO size");
static_assert(offsetof(POINTER_TOUCH_INFO_, touchFlags) == (TT_64 ? 96 : 88), "POINTER_TOUCH_INFO.touchFlags");
static_assert(offsetof(POINTER_TOUCH_INFO_, rcContact) == (TT_64 ? 104 : 96), "POINTER_TOUCH_INFO.rcContact");

struct POINTER_PEN_INFO_ {
    POINTER_INFO_ pointerInfo;
    UINT32 penFlags;
    UINT32 penMask;
    UINT32 pressure;
    UINT32 rotation;
    int32_t tiltX;
    int32_t tiltY;
};
static_assert(sizeof(POINTER_PEN_INFO_) == (TT_64 ? 120 : 112), "POINTER_PEN_INFO size");
static_assert(offsetof(POINTER_PEN_INFO_, penFlags) == (TT_64 ? 96 : 88), "POINTER_PEN_INFO.penFlags");
static_assert(offsetof(POINTER_PEN_INFO_, tiltY) == (TT_64 ? 116 : 108), "POINTER_PEN_INFO.tiltY");

struct POINTER_TYPE_INFO_ {
    DWORD type;
    union {
        POINTER_TOUCH_INFO_ touchInfo;
        POINTER_PEN_INFO_ penInfo;
    };
};
static_assert(sizeof(POINTER_TYPE_INFO_) == (TT_64 ? 152 : 144), "POINTER_TYPE_INFO size");
static_assert(offsetof(POINTER_TYPE_INFO_, touchInfo) == 8, "POINTER_TYPE_INFO.touchInfo");
static_assert(offsetof(POINTER_TYPE_INFO_, penInfo) == 8, "POINTER_TYPE_INFO.penInfo");

struct POINTER_DEVICE_INFO_ {
    DWORD displayOrientation;
    HANDLE device;
    DWORD pointerDeviceType;
    HMONITOR monitor;
    ULONG startingCursorId;
    USHORT maxActiveContacts;
    WCHAR productString[520];
};
static_assert(sizeof(POINTER_DEVICE_INFO_) == (TT_64 ? 1080 : 1064), "POINTER_DEVICE_INFO size");
static_assert(offsetof(POINTER_DEVICE_INFO_, device) == (TT_64 ? 8 : 4), "POINTER_DEVICE_INFO.device");
static_assert(offsetof(POINTER_DEVICE_INFO_, monitor) == (TT_64 ? 24 : 12), "POINTER_DEVICE_INFO.monitor");
static_assert(offsetof(POINTER_DEVICE_INFO_, productString) == (TT_64 ? 38 : 22), "POINTER_DEVICE_INFO.productString");

struct POINTER_DEVICE_PROPERTY_ {
    int32_t logicalMin;
    int32_t logicalMax;
    int32_t physicalMin;
    int32_t physicalMax;
    UINT32 unit;
    UINT32 unitExponent;
    USHORT usagePageId;
    USHORT usageId;
};
static_assert(sizeof(POINTER_DEVICE_PROPERTY_) == 28, "POINTER_DEVICE_PROPERTY size");

struct POINTER_DEVICE_CURSOR_INFO_ {
    UINT32 cursorId;
    DWORD cursor;
};
static_assert(sizeof(POINTER_DEVICE_CURSOR_INFO_) == 8, "POINTER_DEVICE_CURSOR_INFO size");

struct INPUT_TRANSFORM_ {
    float m[4][4];
};
static_assert(sizeof(INPUT_TRANSFORM_) == 64, "INPUT_TRANSFORM size");

struct TOUCHINPUT_ {
    LONG x;
    LONG y;
    HANDLE hSource;
    DWORD dwID;
    DWORD dwFlags;
    DWORD dwMask;
    DWORD dwTime;
    ULONG_PTR dwExtraInfo;
    DWORD cxContact;
    DWORD cyContact;
};
static_assert(sizeof(TOUCHINPUT_) == (TT_64 ? 48 : 40), "TOUCHINPUT size");
static_assert(offsetof(TOUCHINPUT_, hSource) == 8, "TOUCHINPUT.hSource");
static_assert(offsetof(TOUCHINPUT_, dwExtraInfo) == (TT_64 ? 32 : 28), "TOUCHINPUT.dwExtraInfo");

struct SYNTHETIC_DEVICE_CREATION_PARAMS_ {
    DWORD pointerType;
    ULONG maxCount;
    DWORD feedbackMode;
    HMONITOR hMonitor;
    ULONG deviceWidth;
    ULONG deviceHeight;
    DWORD options;
};
static_assert(sizeof(SYNTHETIC_DEVICE_CREATION_PARAMS_) == (TT_64 ? 40 : 28), "SYNTHETIC_DEVICE_CREATION_PARAMS size");

struct GestureConfig_ { DWORD dwID, dwWant, dwBlock; };
static_assert(sizeof(GestureConfig_) == 12, "GESTURECONFIG size");

/* ---- Engine state ---- */
struct PointerDevice {
    HANDLE handle;
    DWORD pointerType;
    DWORD deviceType;
    ULONG maxContacts;
    DWORD feedbackMode;
    HMONITOR monitor;
    ULONG deviceWidth;
    ULONG deviceHeight;
    DWORD options;
    UINT32 startingCursorId;
    UINT32 cursorCount;
    bool synthetic;      /* true: CreateSyntheticPointerDevice*, visible in GetPointerDevices */
    WCHAR product[64];
};

struct FrameContact {
    POINTER_TYPE_INFO_ data;
    UINT32 cursorId;
    INPUT_TRANSFORM_ transform;
};

struct PointerFrame {
    UINT32 frameId;
    uint64_t seq;
    HANDLE sourceDevice;
    DWORD pointerType;
    DWORD owner_tid; /* non-zero for per-thread PT_MOUSE frames */
    std::vector<FrameContact> contacts;
};


struct DevNotifyEntry {
    HWND hwnd;
    bool notifyRange;
};

struct POINTS_ { int16_t x, y; };

struct alignas(8) GESTUREINFO_ {
    UINT cbSize;
    DWORD dwFlags;
    DWORD dwID;
    HWND hwndTarget;
    POINTS_ ptsLocation;
    DWORD dwInstanceID;
    DWORD dwSequenceID;
    alignas(8) ULONGLONG ullArguments;
    UINT cbExtraArgs;
    UINT reserved_pad_;
};
static_assert(sizeof(GESTUREINFO_) == (TT_64 ? 56 : 48), "GESTUREINFO_ ABI size");
static_assert(offsetof(GESTUREINFO_, hwndTarget) == (TT_64 ? 16 : 12), "GESTUREINFO_ hwndTarget");
static_assert(offsetof(GESTUREINFO_, ullArguments) == (TT_64 ? 40 : 32), "GESTUREINFO_ ullArguments");
static_assert(offsetof(GESTUREINFO_, cbExtraArgs) == (TT_64 ? 48 : 40), "GESTUREINFO_ cbExtraArgs");

struct GestureHandleEntry {
    HANDLE handle;
    GESTUREINFO_ info;
    std::vector<BYTE> extra;
};

struct WndGesture {
    HWND hwnd;
    std::vector<GestureConfig_> items;
};

pthread_mutex_t pointer_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t gesture_lock = PTHREAD_MUTEX_INITIALIZER;

int mouse_in_pointer_state = -1;   /* -1 unset, 0 disabled, 1 enabled (atomic) */

std::vector<PointerDevice> pointer_devices;
PointerDevice touch_inj_dev = {};
bool touch_inj_ready = false;

struct PtrHistKey {
    HANDLE dev;
    UINT32 pid;
    DWORD ptype;
    bool operator==(const PtrHistKey &o) const { return dev == o.dev && pid == o.pid && ptype == o.ptype; }
};
struct PtrHistKeyHash {
    size_t operator()(const PtrHistKey &k) const {
        return std::hash<HANDLE>{}(k.dev) ^ ((size_t)k.pid * 0x9e3779b9u) ^ ((size_t)k.ptype * 0x85ebca6bu);
    }
};
struct PtrContactState {
    UINT32 count = 0;
    uint64_t start_seq = 0; /* monotonic frame seq where current contact gesture started */
    uint64_t end_seq = 0;   /* monotonic frame seq where UP/CANCELED ended it, or 0 while active */
};
std::deque<PointerFrame> frame_ring;     /* chronological order */
std::unordered_map<PtrHistKey, PtrContactState, PtrHistKeyHash> pointer_contacts;
std::vector<PtrHistKey> ended_contact_keys;
uint64_t next_frame_seq = 1;
std::map<HANDLE, std::vector<TOUCHINPUT_>> touch_handles;   /* capped at MAX_TOUCH_HANDLES (programs that close none) */
std::vector<DevNotifyEntry> dev_notify_windows;
std::vector<WndGesture> gesture_cfgs;
std::vector<GestureHandleEntry> gesture_handles;
struct PtpWindowEntry { HWND hwnd; DWORD flags; };
std::vector<PtpWindowEntry> ptp_windows;
uint32_t g_gesture_cfgs_live = 0;   /* atomic non-empty flag for gesture_cfgs (under gesture_lock) */
uint32_t g_ptr_win_live = 0;        /* atomic non-empty flag for dev_notify_windows|ptp_windows (under pointer_lock) */
static inline void ptr_sync_win_live_locked()
{
    __atomic_store_n(&g_ptr_win_live, (!dev_notify_windows.empty() || !ptp_windows.empty()) ? 1u : 0u, __ATOMIC_RELEASE);
}
struct RimMonitorMapEntry { HANDLE hRim; HANDLE hDevice; HMONITOR hMonitor; };
std::vector<RimMonitorMapEntry> rim_monitor_maps;
__thread DWORD tls_ptp_thread_flags = 0;

uint32_t next_dev_seq = 1;
uint32_t next_cursor_id = 1;
uint32_t next_frame_id = 1;
uint32_t next_touch_seq = 1;

__thread uint32_t tls_ptr_frame_id = 0;
__thread uint16_t tls_ptr_id = 0;

static inline __attribute__((always_inline)) BOOL no_pointer() { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
static inline __attribute__((always_inline)) BOOL no_touch_handle() { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

static LONG clamp_i32(int64_t v)
{
    if (v > INT32_MAX) return INT32_MAX;
    if (v < INT32_MIN) return INT32_MIN;
    return (LONG)v;
}

static DWORD clamp_u32_pos(int64_t v)
{
    if (v <= 0) return 0;
    if (v > UINT32_MAX) return UINT32_MAX;
    return (DWORD)v;
}

static INPUT_TRANSFORM_ identity_transform()
{
    INPUT_TRANSFORM_ t = {};
    t.m[0][0] = 1.0f; t.m[1][1] = 1.0f; t.m[2][2] = 1.0f; t.m[3][3] = 1.0f;
    return t;
}

static void copy_wstr(WCHAR *dst, size_t cap, const char *src)
{
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    dst[i] = 0;
}

static RECT device_display_rect(const PointerDevice &d)
{
    int mi = d.monitor ? monitor_index(d.monitor) : 0;
    int mc = tt_wl_monitor_count();
    if (mi < 0 || mi >= mc) mi = 0;
    return monitor_rect(mi);
}

static void compute_device_rects(const PointerDevice &d, RECT *dev_r, RECT *disp_r)
{
    RECT dr = device_display_rect(d);
    if (disp_r) *disp_r = dr;
    if (dev_r) {
        LONG dw = (d.deviceWidth > 0 && d.deviceWidth <= (ULONG)INT32_MAX) ? (LONG)d.deviceWidth : 0;
        LONG dh = (d.deviceHeight > 0 && d.deviceHeight <= (ULONG)INT32_MAX) ? (LONG)d.deviceHeight : 0;
        if (dw <= 0 || dh <= 0) {
            int64_t w = (int64_t)dr.right - (int64_t)dr.left; if (w <= 0) w = 1920;
            int64_t h = (int64_t)dr.bottom - (int64_t)dr.top; if (h <= 0) h = 1080;
            dw = clamp_i32((w * HIMETRIC_PER_INCH) / 96);
            dh = clamp_i32((h * HIMETRIC_PER_INCH) / 96);
        }
        *dev_r = { 0, 0, dw, dh };
    }
}

static void fill_device_info(const PointerDevice &d, POINTER_DEVICE_INFO_ *out)
{
    memset(out, 0, sizeof *out);
    out->displayOrientation = 0;   /* DMDO_DEFAULT */
    out->device = d.handle;
    out->pointerDeviceType = d.deviceType;
    out->monitor = d.monitor ? d.monitor : HMONITOR_OF(0);
    out->startingCursorId = d.startingCursorId;
    out->maxActiveContacts = (USHORT)d.maxContacts;
    for (size_t i = 0; i < 64 && d.product[i]; i++) out->productString[i] = d.product[i];
}

static PointerDevice *find_device_locked(HANDLE h, bool synthetic_only = false)
{
    if (!h) return nullptr;
    for (auto &d : pointer_devices) if (d.handle == h && (!synthetic_only || d.synthetic)) return &d;
    if (!synthetic_only && touch_inj_ready && touch_inj_dev.handle == h) return &touch_inj_dev;
    return nullptr;
}

static const POINTER_INFO_ &contact_pinfo(const FrameContact &c)
{
    return c.data.type == PT_PEN_ ? c.data.penInfo.pointerInfo : c.data.touchInfo.pointerInfo;
}

static POINTER_INFO_ &contact_pinfo(FrameContact &c)
{
    return c.data.type == PT_PEN_ ? c.data.penInfo.pointerInfo : c.data.touchInfo.pointerInfo;
}

static bool type_matches(DWORD query_type, DWORD entry_type)
{
    if (query_type == PT_POINTER_) return true;
    return query_type == entry_type;
}

/* Find newest frame index containing pointerId with matching type; -1 if none. */
static int find_latest_frame_locked(UINT32 pointerId, DWORD query_type, size_t *contact_idx_out)
{
    DWORD cur_tid = tt_thread_has_teb() ? (DWORD)tt_current()->tid : 0u;
    for (int fi = (int)frame_ring.size() - 1; fi >= 0; fi--) {
        const auto &f = frame_ring[(size_t)fi];
        if (f.owner_tid && cur_tid && f.owner_tid != cur_tid) continue;
        for (size_t ci = 0; ci < f.contacts.size(); ci++) {
            const POINTER_INFO_ &pi = contact_pinfo(f.contacts[ci]);
            if (pi.pointerId == pointerId) {
                if (!type_matches(query_type, pi.pointerType)) return -1;
                if (contact_idx_out) *contact_idx_out = ci;
                return fi;
            }
        }
    }
    return -1;
}

/* Record a non-mouse contact into pointer_contacts; starts fresh history if a previous gesture ended. */
static UINT32 record_contact_locked(HANDLE dev, UINT32 pid, DWORD ptype, UINT32 pflags, uint64_t seq, bool *restarted)
{
    PtrHistKey key{ dev, pid, ptype };
    auto it = pointer_contacts.find(key);
    if (it == pointer_contacts.end()) {
        if (!tt::try_hash_insert_probe(pointer_contacts)) return 1u;
        it = pointer_contacts.emplace(key, PtrContactState{}).first;
    }
    PtrContactState &st = it->second;
    const bool was_ended = (st.end_seq != 0);
    if (was_ended) {
        st.count = 0;
        st.start_seq = seq;
        st.end_seq = 0;
        if (restarted) *restarted = true;
    } else if (st.count == 0) {
        st.start_seq = seq;
    }
    UINT32 hcnt = ++st.count;
    if (pflags & (POINTER_FLAG_UP_ | POINTER_FLAG_CANCELED_)) {
        st.end_seq = seq;
        if (!was_ended && tt::try_vec_grow(ended_contact_keys, ended_contact_keys.size() + 1))
            ended_contact_keys.push_back(key);
    }
    return hcnt;
}

/* Reclaim superseded completed frames and prune completed contact keys on `dev` without capping live gestures. */
static void reclaim_completed_frames_locked(HANDLE dev, uint64_t cur_seq, bool restarted)
{
    bool pruned = false;
    if (!ended_contact_keys.empty()) {
        size_t w = 0;
        for (size_t r = 0; r < ended_contact_keys.size(); r++) {
            const PtrHistKey &k = ended_contact_keys[r];
            if (k.dev != dev) {
                if (w != r) ended_contact_keys[w] = k;
                w++;
                continue;
            }
            auto it = pointer_contacts.find(k);
            if (it == pointer_contacts.end() || it->second.end_seq == 0)
                continue;
            if (it->second.end_seq < cur_seq) {
                pointer_contacts.erase(it);
                pruned = true;
                continue;
            }
            if (w != r) ended_contact_keys[w] = k;
            w++;
        }
        ended_contact_keys.resize(w);
    }
    if (!pruned && !restarted) return;

    size_t w = 0;
    for (size_t r = 0; r < frame_ring.size(); r++) {
        PointerFrame &f = frame_ring[r];
        bool keep = (f.seq == cur_seq || f.pointerType == PT_MOUSE_ || f.sourceDevice != dev);
        if (!keep) {
            for (const auto &c : f.contacts) {
                const POINTER_INFO_ &pi = contact_pinfo(c);
                auto it = pointer_contacts.find({ f.sourceDevice, pi.pointerId, pi.pointerType });
                if (it != pointer_contacts.end() && f.seq >= it->second.start_seq) {
                    keep = true;
                    break;
                }
            }
        }
        if (keep) {
            if (w != r) frame_ring[w] = std::move(f);
            w++;
        }
    }
    frame_ring.resize(w);
}

/* Reclaim all frames and contact state belonging to a destroyed synthetic pointer device. */
static void reclaim_device_frames_locked(HANDLE dev)
{
    size_t w = 0;
    for (size_t r = 0; r < frame_ring.size(); r++) {
        if (frame_ring[r].sourceDevice != dev) {
            if (w != r) frame_ring[w] = std::move(frame_ring[r]);
            w++;
        }
    }
    frame_ring.resize(w);
    for (auto it = pointer_contacts.begin(); it != pointer_contacts.end(); ) {
        if (it->first.dev == dev) it = pointer_contacts.erase(it);
        else ++it;
    }
    size_t ew = 0;
    for (size_t er = 0; er < ended_contact_keys.size(); er++) {
        if (ended_contact_keys[er].dev != dev) {
            if (ew != er) ended_contact_keys[ew] = ended_contact_keys[er];
            ew++;
        }
    }
    ended_contact_keys.resize(ew);
}

/* Collect history for pointerId in reverse chronological order (newest first). */
static void collect_pointer_history_locked(UINT32 pointerId, DWORD query_type, std::vector<const FrameContact *> &out)
{
    out.clear();
    DWORD cur_tid = tt_thread_has_teb() ? (DWORD)tt_current()->tid : 0u;
    DWORD matched_type = 0;
    HANDLE matched_dev = nullptr;
    uint64_t min_seq = 0;
    UINT32 max_count = 0;
    for (int fi = (int)frame_ring.size() - 1; fi >= 0; fi--) {
        const auto &f = frame_ring[(size_t)fi];
        if (!out.empty() && min_seq && f.seq < min_seq) break;
        if (f.owner_tid && cur_tid && f.owner_tid != cur_tid) continue;
        for (const auto &c : f.contacts) {
            const POINTER_INFO_ &pi = contact_pinfo(c);
            if (pi.pointerId == pointerId) {
                if (out.empty()) {
                    if (!type_matches(query_type, pi.pointerType)) return;
                    matched_type = pi.pointerType;
                    matched_dev = f.sourceDevice;
                    auto st_it = pointer_contacts.find({ matched_dev, pointerId, matched_type });
                    if (st_it != pointer_contacts.end() && f.seq >= st_it->second.start_seq) {
                        min_seq = st_it->second.start_seq;
                        max_count = st_it->second.count;
                    }
                    if (!tt::try_vec_grow(out, out.size() + 1)) return;
                    out.push_back(&c);
                } else if (pi.pointerType == matched_type && f.sourceDevice == matched_dev) {
                    if (pi.pointerFlags & (POINTER_FLAG_UP_ | POINTER_FLAG_CANCELED_)) return;
                    if (!tt::try_vec_grow(out, out.size() + 1)) return;
                    out.push_back(&c);
                }
                if (max_count && out.size() >= max_count) return;
                break;
            }
        }
    }
}

static bool copy_contact_to_buf(const FrameContact &c, DWORD query_type, uint8_t *dst)
{
    if (query_type == PT_POINTER_) {
        const POINTER_INFO_ &pi = contact_pinfo(c);
        return tt_poke_copy(dst, &pi, sizeof pi);
    } else if (query_type == PT_TOUCH_ || query_type == PT_TOUCHPAD_) {
        return tt_poke_copy(dst, &c.data.touchInfo, sizeof c.data.touchInfo);
    } else if (query_type == PT_PEN_) {
        return tt_poke_copy(dst, &c.data.penInfo, sizeof c.data.penInfo);
    }
    return true;
}

static size_t elem_size_for(DWORD query_type)
{
    if (query_type == PT_TOUCH_ || query_type == PT_TOUCHPAD_) return sizeof(POINTER_TOUCH_INFO_);
    if (query_type == PT_PEN_) return sizeof(POINTER_PEN_INFO_);
    return sizeof(POINTER_INFO_);
}

static void notify_device_change(HANDLE dev, DWORD flag)
{
    std::vector<HWND> targets;
    pthread_mutex_lock(&pointer_lock);
    for (size_t i = 0; i < dev_notify_windows.size(); ) {
        if (!tt_window_get(dev_notify_windows[i].hwnd)) {
            dev_notify_windows[i] = dev_notify_windows.back();
            dev_notify_windows.pop_back();
        } else {
            if (tt::try_vec_grow(targets, targets.size() + 1))
                targets.push_back(dev_notify_windows[i].hwnd);
            i++;
        }
    }
    ptr_sync_win_live_locked();
    pthread_mutex_unlock(&pointer_lock);
    for (HWND h : targets) {
        if (tt_window *w = tt_window_get(h))
            queue_post(w->thread, h, WM_POINTERDEVICECHANGE_, (WPARAM)flag, (LPARAM)dev);
    }
}

constexpr uint32_t MAX_DEV_HANDLE_SLOTS_ = 0xBFFFFu; /* 0x50440001..0x504FFFFF */
static HANDLE alloc_device_handle_locked()
{
    if (pointer_devices.size() >= MAX_DEV_HANDLE_SLOTS_) return nullptr;
    for (;;) {
        uint32_t seq = (next_dev_seq++ % MAX_DEV_HANDLE_SLOTS_) + 1u;
        HANDLE h = (HANDLE)(uintptr_t)(0x50440000u + seq);
        if (!find_device_locked(h)) return h;
    }
}

static HANDLE alloc_touch_handle_locked(std::vector<TOUCHINPUT_> &&inputs)
{
    decltype(touch_handles)::node_type nh;
    if (touch_handles.size() >= MAX_TOUCH_HANDLES) {   /* the oldest goes: the first one from the next number on, round the end */
        auto old = touch_handles.lower_bound((HANDLE)(uintptr_t)(0x54490000u + (next_touch_seq & 0xFFFFFu)));
        nh = touch_handles.extract(old != touch_handles.end() ? old : touch_handles.begin());
    }
    HANDLE h = nullptr;
    for (;;) {
        uint32_t seq = next_touch_seq++ & 0xFFFFFu;
        if (!seq) continue;
        h = (HANDLE)(uintptr_t)(0x54490000u + seq);
        if (!touch_handles.count(h)) break;
    }
    if (nh) {
        nh.key() = h;
        nh.mapped() = std::move(inputs);
        auto ins = touch_handles.insert(std::move(nh));
        if (!ins.inserted) ins.position->second = std::move(ins.node.mapped());
        return h;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(touch_handles)::value_type) + 64u))
        return nullptr;
    touch_handles.emplace(h, std::move(inputs));
    return h;
}

static bool valid_pointer_flags(UINT32 flags)
{
    UINT32 action = flags & (POINTER_FLAG_DOWN_ | POINTER_FLAG_UPDATE_ | POINTER_FLAG_UP_);
    return action != 0 && (action & (action - 1)) == 0;
}

static UINT msg_for_pointer_flags(UINT32 flags)
{
    if (flags & POINTER_FLAG_DOWN_) return WM_POINTERDOWN_;
    if (flags & POINTER_FLAG_UP_) return WM_POINTERUP_;
    return WM_POINTERUPDATE_;
}

static DWORD touch_flags_from_pointer(UINT32 pf)
{
    DWORD tf = 0;
    if (pf & POINTER_FLAG_DOWN_) tf |= TOUCHEVENTF_DOWN_;
    else if (pf & POINTER_FLAG_UP_) tf |= TOUCHEVENTF_UP_;
    else tf |= TOUCHEVENTF_MOVE_;
    if (pf & POINTER_FLAG_INRANGE_) tf |= TOUCHEVENTF_INRANGE_;
    if (pf & POINTER_FLAG_PRIMARY_) tf |= TOUCHEVENTF_PRIMARY_;
    return tf;
}

/* Shared injection core for both InjectTouchInput and InjectSyntheticPointerInput. */
static BOOL inject_frame(const PointerDevice &dev_snap, std::vector<POINTER_TYPE_INFO_> &items)
{
    const UINT32 count = (UINT32)items.size();
    /* Validate flags and reject duplicate caller pointerIds within one frame before remapping. */
    for (UINT32 i = 0; i < count; i++) {
        const POINTER_INFO_ &pi = items[i].type == PT_PEN_ ? items[i].penInfo.pointerInfo : items[i].touchInfo.pointerInfo;
        if (!valid_pointer_flags(pi.pointerFlags)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        for (UINT32 j = 0; j < i; j++) {
            const POINTER_INFO_ &pj = items[j].type == PT_PEN_ ? items[j].penInfo.pointerInfo : items[j].touchInfo.pointerInfo;
            if (pj.pointerId == pi.pointerId) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        }
    }
    /* Pointer ID 0 is invalid on query APIs and pointer ID 1 is reserved for PT_MOUSE on Windows;
     * remap 0 and 1 deterministically to free synthetic IDs (0x8000..0xFFFF) not used in this frame. */
    for (UINT32 i = 0; i < count; i++) {
        POINTER_INFO_ &pi = items[i].type == PT_PEN_ ? items[i].penInfo.pointerInfo : items[i].touchInfo.pointerInfo;
        if (pi.pointerId <= 1u) {
            UINT32 cand = 0x8000u + pi.pointerId;
            for (;;) {
                bool used = false;
                for (UINT32 k = 0; k < count; k++) {
                    if (k == i) continue;
                    const POINTER_INFO_ &pk = items[k].type == PT_PEN_ ? items[k].penInfo.pointerInfo : items[k].touchInfo.pointerInfo;
                    if (pk.pointerId == cand) { used = true; break; }
                }
                if (!used) break;
                cand = (cand == 0xFFFFu) ? 0x8000u : (cand + 1u);
            }
            pi.pointerId = cand;
        }
    }

    note_input();
    uint64_t now_qpc = tt_qpc_fast_100ns();
    DWORD now_ms = (DWORD)((now_qpc + tt_tick_offset_100ns) / 10000);
    RECT dev_r = {}, disp_r = {};
    compute_device_rects(dev_snap, &dev_r, &disp_r);
    int64_t disp_w = (int64_t)disp_r.right - (int64_t)disp_r.left; if (disp_w <= 0) disp_w = 1920;
    int64_t disp_h = (int64_t)disp_r.bottom - (int64_t)disp_r.top; if (disp_h <= 0) disp_h = 1080;

    /* Hit-test target windows BEFORE acquiring pointer_lock (never call window_from_point under pointer_lock). */
    std::vector<HWND> targets;
    if (!tt::try_vec_grow(targets, count)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    targets.assign(count, nullptr);
    for (UINT32 i = 0; i < count; i++) {
        POINTER_INFO_ &pi = items[i].type == PT_PEN_ ? items[i].penInfo.pointerInfo : items[i].touchInfo.pointerInfo;
        if (pi.hwndTarget && tt_window_get(pi.hwndTarget)) {
            targets[i] = pi.hwndTarget;
        } else {
            targets[i] = window_from_point(pi.ptPixelLocation);
            pi.hwndTarget = targets[i];
        }
    }

    struct PendingPtrMsg { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; };
    struct PendingTouchMsg { HWND hwnd; UINT count; HANDLE hTouch; };
    std::vector<PendingPtrMsg> ptr_msgs;
    std::vector<PendingTouchMsg> touch_msgs;
    if (!tt::try_vec_grow(ptr_msgs, count)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }

    pthread_mutex_lock(&pointer_lock);
    PointerFrame frame;
    if (!tt::try_vec_grow(frame.contacts, count) || !tt::try_deque_push_ok(frame_ring)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    UINT32 fid = next_frame_id++;
    if (!fid) fid = next_frame_id++;
    uint64_t fseq = next_frame_seq++;
    bool had_ended = !ended_contact_keys.empty();
    bool restarted = false;

    frame.frameId = fid;
    frame.seq = fseq;
    frame.sourceDevice = dev_snap.handle;
    frame.pointerType = dev_snap.pointerType;
    frame.owner_tid = 0;
    frame_ring.push_back(std::move(frame));
    PointerFrame &stored_frame = frame_ring.back();

    for (UINT32 i = 0; i < count; i++) {
        FrameContact fc = {};
        fc.data = items[i];
        POINTER_INFO_ &pi = contact_pinfo(fc);
        pi.pointerType = dev_snap.pointerType;
        pi.frameId = fid;
        pi.sourceDevice = dev_snap.handle;
        pi.hwndTarget = targets[i];
        if (!pi.dwTime) pi.dwTime = now_ms;
        if (!pi.PerformanceCount) pi.PerformanceCount = now_qpc;
        if (pi.ptPixelLocationRaw.x == 0 && pi.ptPixelLocationRaw.y == 0 &&
            (pi.ptPixelLocation.x != 0 || pi.ptPixelLocation.y != 0))
            pi.ptPixelLocationRaw = pi.ptPixelLocation;
        if (pi.ptHimetricLocation.x == 0 && pi.ptHimetricLocation.y == 0) {
            int64_t dx = (int64_t)pi.ptPixelLocation.x - (int64_t)disp_r.left;
            int64_t dy = (int64_t)pi.ptPixelLocation.y - (int64_t)disp_r.top;
            pi.ptHimetricLocation.x = clamp_i32((dx * (int64_t)dev_r.right) / disp_w);
            pi.ptHimetricLocation.y = clamp_i32((dy * (int64_t)dev_r.bottom) / disp_h);
        }
        if (pi.ptHimetricLocationRaw.x == 0 && pi.ptHimetricLocationRaw.y == 0)
            pi.ptHimetricLocationRaw = pi.ptHimetricLocation;

        if (fc.data.type == PT_TOUCH_ && (fc.data.touchInfo.touchMask & TOUCH_MASK_CONTACTAREA_)) {
            const RECT &rc = fc.data.touchInfo.rcContact;
            RECT &rcr = fc.data.touchInfo.rcContactRaw;
            if (rcr.left == 0 && rcr.top == 0 && rcr.right == 0 && rcr.bottom == 0) rcr = rc;
        }

        /* Track history count in O(1) per (sourceDevice, pointerId, pointerType). */
        pi.historyCount = record_contact_locked(dev_snap.handle, pi.pointerId, pi.pointerType, pi.pointerFlags, fseq, &restarted);

        fc.cursorId = dev_snap.startingCursorId;
        if (fc.data.type == PT_PEN_ && (fc.data.penInfo.penFlags & PEN_FLAG_ERASER_) && dev_snap.cursorCount > 1)
            fc.cursorId = dev_snap.startingCursorId + 1;
        fc.transform = identity_transform();

        if (pi.hwndTarget) {
            WPARAM wp = (WPARAM)(((uint32_t)(pi.pointerFlags & 0xFFFFu) << 16) | (uint32_t)(pi.pointerId & 0xFFFFu));
            LPARAM lp = (LPARAM)(((uint32_t)(uint16_t)pi.ptPixelLocation.y << 16) |
                                 (uint32_t)(uint16_t)pi.ptPixelLocation.x);
            ptr_msgs.push_back({ pi.hwndTarget, msg_for_pointer_flags(pi.pointerFlags), wp, lp });
        }
        stored_frame.contacts.push_back(fc);
    }

    if (had_ended || restarted) reclaim_completed_frames_locked(dev_snap.handle, fseq, restarted);

    /* For touch frames, group contacts by target HWND registered with RegisterTouchWindow and allocate HTOUCHINPUTs. */
    if (dev_snap.pointerType == PT_TOUCH_) {
        const auto &stored = frame_ring.back().contacts;
        std::vector<HWND> seen_hw;
        for (size_t i = 0; i < stored.size(); i++) {
            HWND h = stored[i].data.touchInfo.pointerInfo.hwndTarget;
            if (!h) continue;
            bool already = false;
            for (HWND s : seen_hw) if (s == h) { already = true; break; }
            if (already) continue;
            if (!tt::try_vec_grow(seen_hw, seen_hw.size() + 1)) break;
            seen_hw.push_back(h);
            tt_window *w = tt_window_get(h);
            if (!w || !(__atomic_load_n(&w->touch, __ATOMIC_ACQUIRE) & TOUCH_REGISTERED)) continue;
            std::vector<TOUCHINPUT_> tis;
            for (const auto &c : stored) {
                const POINTER_TOUCH_INFO_ &pti = c.data.touchInfo;
                if (pti.pointerInfo.hwndTarget != h) continue;
                TOUCHINPUT_ ti = {};
                ti.x = clamp_i32((int64_t)pti.pointerInfo.ptPixelLocation.x * 100);
                ti.y = clamp_i32((int64_t)pti.pointerInfo.ptPixelLocation.y * 100);
                ti.hSource = pti.pointerInfo.sourceDevice;
                ti.dwID = pti.pointerInfo.pointerId;
                ti.dwFlags = touch_flags_from_pointer(pti.pointerInfo.pointerFlags);
                ti.dwMask = TOUCHINPUTMASKF_TIMEFROMSYSTEM_;
                ti.dwTime = pti.pointerInfo.dwTime;
                if (pti.touchMask & TOUCH_MASK_CONTACTAREA_) {
                    ti.dwMask |= TOUCHINPUTMASKF_CONTACTAREA_;
                    int64_t cw = (int64_t)pti.rcContact.right - (int64_t)pti.rcContact.left;
                    int64_t ch = (int64_t)pti.rcContact.bottom - (int64_t)pti.rcContact.top;
                    ti.cxContact = clamp_u32_pos(cw > 0 ? cw * 100 : 0);
                    ti.cyContact = clamp_u32_pos(ch > 0 ? ch * 100 : 0);
                }
                if (!tt::try_vec_grow(tis, tis.size() + 1)) { tis.clear(); break; }
                tis.push_back(ti);
            }
            if (!tis.empty() && tt::try_vec_grow(touch_msgs, touch_msgs.size() + 1)) {
                UINT nti = (UINT)tis.size();
                HANDLE ht = alloc_touch_handle_locked(std::move(tis));
                if (ht) touch_msgs.push_back({ h, nti, ht });
            }
        }
    }
    pthread_mutex_unlock(&pointer_lock);

    /* Post messages outside pointer_lock so we never hold pointer_lock across queue locks. */
    uint8_t src_dev = dev_snap.pointerType == PT_TOUCH_ ? IMDT_TOUCH_ :
                      dev_snap.pointerType == PT_PEN_ ? IMDT_PEN_ :
                      dev_snap.pointerType == PT_MOUSE_ ? IMDT_MOUSE_ :
                      dev_snap.pointerType == PT_TOUCHPAD_ ? IMDT_TOUCHPAD_ : IMDT_UNAVAILABLE_;
    uint16_t ptr_src = input_src_pack(src_dev, IMO_INJECTED_);
    for (const auto &pm : ptr_msgs) {
        if (tt_window *w = tt_window_get(pm.hwnd))
            queue_post(w->thread, pm.hwnd, pm.msg, pm.wp, pm.lp, false, QS_POINTER_, 0, fid, ptr_src);
    }
    for (const auto &tm : touch_msgs) {
        tt_window *w = tt_window_get(tm.hwnd);
        if (!w || !queue_post(w->thread, tm.hwnd, WM_TOUCH_, (WPARAM)(tm.count & 0xFFFFu), (LPARAM)tm.hTouch, false, QS_TOUCH_, 0, 0, ptr_src))
            pointer_defwndproc_touch((LPARAM)tm.hTouch);
    }
    return TRUE;
}

/* ---- Generic query helpers ---- */
static __attribute__((noinline)) BOOL query_single_pointer_body(UINT32 id, DWORD query_type, void *out)
{
    size_t esz = elem_size_for(query_type);
    if (!tt_mem_writable(out, esz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    FrameContact snap = {};
    pthread_mutex_lock(&pointer_lock);
    size_t ci = 0;
    int fi = find_latest_frame_locked(id, query_type, &ci);
    if (fi < 0) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    snap = frame_ring[(size_t)fi].contacts[ci];
    pthread_mutex_unlock(&pointer_lock);
    if (!copy_contact_to_buf(snap, query_type, (uint8_t *)out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL query_single_pointer(UINT32 id, DWORD query_type, void *out)
{
    if (!id || !out) return no_pointer();
    return query_single_pointer_body(id, query_type, out);
}

static WINAPI BOOL query_pointer_history(UINT32 id, DWORD query_type, UINT32 *entriesCount, void *out)
{
    if (!id || !entriesCount) return no_pointer();
    UINT32 cap = 0;
    if (!tt_mem_writable(entriesCount, sizeof *entriesCount) || !tt_peek_copy(&cap, entriesCount, sizeof cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (cap && !out) return no_pointer();
    size_t esz = elem_size_for(query_type);
    if (out && cap) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, esz, &bytes)) return no_pointer();
        if (!tt_mem_writable(out, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }

    std::vector<FrameContact> snap;
    UINT32 avail = 0;
    pthread_mutex_lock(&pointer_lock);
    std::vector<const FrameContact *> hist;
    collect_pointer_history_locked(id, query_type, hist);
    if (hist.empty()) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    avail = (UINT32)hist.size();
    if (out && cap) {
        UINT32 n = cap < avail ? cap : avail;
        if (!tt::try_vec_grow(snap, n)) {
            pthread_mutex_unlock(&pointer_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (UINT32 i = 0; i < n; i++) snap.push_back(*hist[i]);
    }
    pthread_mutex_unlock(&pointer_lock);
    for (size_t i = 0; i < snap.size(); i++)
        if (!copy_contact_to_buf(snap[i], query_type, (uint8_t *)out + i * esz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(entriesCount, &avail, sizeof avail)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL query_pointer_frame(UINT32 id, DWORD query_type, UINT32 *pointerCount, void *out)
{
    if (!id || !pointerCount) return no_pointer();
    UINT32 cap = 0;
    if (!tt_mem_writable(pointerCount, sizeof *pointerCount) || !tt_peek_copy(&cap, pointerCount, sizeof cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (cap && !out) return no_pointer();
    size_t esz = elem_size_for(query_type);
    if (out && cap) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, esz, &bytes)) return no_pointer();
        if (!tt_mem_writable(out, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }

    std::vector<FrameContact> snap;
    UINT32 needed = 0;
    pthread_mutex_lock(&pointer_lock);
    size_t ci = 0;
    int fi = find_latest_frame_locked(id, query_type, &ci);
    if (fi < 0) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    const auto &f = frame_ring[(size_t)fi];
    needed = 0;
    for (const auto &c : f.contacts) {
        if (type_matches(query_type, contact_pinfo(c).pointerType)) needed++;
    }
    if (!out) {
        pthread_mutex_unlock(&pointer_lock);
        if (!tt_poke_copy(pointerCount, &needed, sizeof needed)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (cap < needed) {
        pthread_mutex_unlock(&pointer_lock);
        if (!tt_poke_copy(pointerCount, &needed, sizeof needed)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt::try_vec_grow(snap, needed)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (const auto &c : f.contacts) {
        if (type_matches(query_type, contact_pinfo(c).pointerType)) snap.push_back(c);
    }
    pthread_mutex_unlock(&pointer_lock);
    for (UINT32 i = 0; i < needed; i++)
        if (!copy_contact_to_buf(snap[i], query_type, (uint8_t *)out + i * esz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(pointerCount, &needed, sizeof needed)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI __attribute__((noinline)) BOOL query_pointer_frame_history_body(UINT32 id, DWORD query_type, UINT32 *entriesCount, UINT32 *pointerCount, void *out)
{
    UINT32 ecap = 0, pcap = 0;
    if (!tt_mem_writable(entriesCount, sizeof *entriesCount) ||
        !tt_mem_writable(pointerCount, sizeof *pointerCount) ||
        !tt_peek_copy(&ecap, entriesCount, sizeof ecap) ||
        !tt_peek_copy(&pcap, pointerCount, sizeof pcap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if ((ecap || pcap) && !out) return no_pointer();
    size_t esz = elem_size_for(query_type);
    if (out && ecap && pcap) {
        size_t total = 0, bytes = 0;
        if (!tt::checked_mul((size_t)ecap, (size_t)pcap, &total) ||
            !tt::checked_mul(total, esz, &bytes)) return no_pointer();
        if (!tt_mem_writable(out, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }

    pthread_mutex_lock(&pointer_lock);
    size_t ci = 0;
    int latest_fi = find_latest_frame_locked(id, query_type, &ci);
    if (latest_fi < 0) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    const PointerFrame &latest = frame_ring[(size_t)latest_fi];
    HANDLE src_dev = latest.sourceDevice;
    DWORD target_type = (query_type == PT_POINTER_) ? contact_pinfo(latest.contacts[ci]).pointerType : query_type;

    /* Capture frames[0]'s ordered pointer-ID set so every history row matches the exact same
     * set of pointers (including `id`) and columns stay aligned across rows. */
    std::vector<UINT32> ref_ids;
    std::vector<const FrameContact *> row0;
    if (!tt::try_vec_grow(ref_ids, latest.contacts.size()) ||
        !tt::try_vec_grow(row0, latest.contacts.size())) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    uint64_t ref_min_seq = 0;
    for (const auto &c : latest.contacts) {
        const POINTER_INFO_ &pi = contact_pinfo(c);
        if (type_matches(query_type, pi.pointerType) && pi.pointerType == target_type) {
            ref_ids.push_back(pi.pointerId);
            row0.push_back(&c);
            auto st_it = pointer_contacts.find({ src_dev, pi.pointerId, pi.pointerType });
            if (st_it != pointer_contacts.end() && latest.seq >= st_it->second.start_seq && st_it->second.start_seq > ref_min_seq)
                ref_min_seq = st_it->second.start_seq;
        }
    }
    UINT32 max_ptrs = (UINT32)ref_ids.size();

    DWORD cur_tid = tt_thread_has_teb() ? (DWORD)tt_current()->tid : 0u;
    std::vector<std::vector<const FrameContact *>> rows;
    if (!tt::try_vec_grow(rows, 1)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    rows.push_back(std::move(row0));
    for (int fi = latest_fi - 1; fi >= 0; fi--) {
        const auto &f = frame_ring[(size_t)fi];
        if (ref_min_seq && f.seq < ref_min_seq) break;
        if (f.owner_tid && cur_tid && f.owner_tid != cur_tid) continue;
        if (f.sourceDevice != src_dev) continue;
        UINT32 cnt = 0;
        for (const auto &c : f.contacts) {
            const POINTER_INFO_ &pi = contact_pinfo(c);
            if (type_matches(query_type, pi.pointerType) && pi.pointerType == target_type) cnt++;
        }
        if (cnt != max_ptrs) break;
        std::vector<const FrameContact *> row;
        if (!tt::try_vec_grow(row, max_ptrs)) {
            pthread_mutex_unlock(&pointer_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        bool all_found = true;
        for (UINT32 want_id : ref_ids) {
            const FrameContact *found = nullptr;
            for (const auto &c : f.contacts) {
                const POINTER_INFO_ &pi = contact_pinfo(c);
                if (pi.pointerId == want_id && type_matches(query_type, pi.pointerType) && pi.pointerType == target_type) {
                    if (!(pi.pointerFlags & (POINTER_FLAG_UP_ | POINTER_FLAG_CANCELED_)))
                        found = &c;
                    break;
                }
            }
            if (!found) { all_found = false; break; }
            row.push_back(found);
        }
        if (!all_found) break;
        if (!tt::try_vec_grow(rows, rows.size() + 1)) {
            pthread_mutex_unlock(&pointer_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        rows.push_back(std::move(row));
    }
    UINT32 avail_entries = (UINT32)rows.size();
    if (!out) {
        pthread_mutex_unlock(&pointer_lock);
        if (!tt_poke_copy(entriesCount, &avail_entries, sizeof avail_entries) ||
            !tt_poke_copy(pointerCount, &max_ptrs, sizeof max_ptrs)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (pcap < max_ptrs) {
        pthread_mutex_unlock(&pointer_lock);
        if (!tt_poke_copy(entriesCount, &avail_entries, sizeof avail_entries) ||
            !tt_poke_copy(pointerCount, &max_ptrs, sizeof max_ptrs)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    UINT32 nentries = ecap < avail_entries ? ecap : avail_entries;
    std::vector<FrameContact> flat;
    size_t flat_n = 0;
    if (!tt::checked_mul((size_t)nentries, (size_t)max_ptrs, &flat_n) ||
        !tt::try_vec_grow(flat, flat_n)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT32 e = 0; e < nentries; e++) {
        for (UINT32 col = 0; col < max_ptrs; col++)
            flat.push_back(*rows[e][col]);
    }
    pthread_mutex_unlock(&pointer_lock);
    for (size_t idx = 0; idx < flat.size(); idx++)
        if (!copy_contact_to_buf(flat[idx], query_type, (uint8_t *)out + idx * esz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(entriesCount, &avail_entries, sizeof avail_entries) ||
        !tt_poke_copy(pointerCount, &max_ptrs, sizeof max_ptrs)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI TT_NOSP __attribute__((noinline)) BOOL query_pointer_frame_history(UINT32 id, DWORD query_type, UINT32 *entriesCount, UINT32 *pointerCount, void *out)
{
    if (!id || !entriesCount || !pointerCount) return no_pointer();
    return query_pointer_frame_history_body(id, query_type, entriesCount, pointerCount, out);
}

static void build_device_properties(const PointerDevice &d, std::vector<POINTER_DEVICE_PROPERTY_> &props)
{
    props.clear();
    RECT dev_r = {}, disp_r = {};
    compute_device_rects(d, &dev_r, &disp_r);
    int64_t dw64 = (int64_t)disp_r.right - (int64_t)disp_r.left;
    int64_t dh64 = (int64_t)disp_r.bottom - (int64_t)disp_r.top;
    LONG dw = dw64 > 0 ? clamp_i32(dw64) : 1920;
    LONG dh = dh64 > 0 ? clamp_i32(dh64) : 1080;
    /* X, Y (Generic Desktop 0x01: 0x30, 0x31), Contact ID (Digitizer 0x0D: 0x51), Tip Pressure (0x0D: 0x30).
     * HID unit 0x11 (cm) with exponent 0x0D (-3) encodes 10^-3 cm = 0.01 mm (HIMETRIC). */
    props.push_back({ 0, dw, 0, dev_r.right, 0x11u, 0x0Du, 0x01, 0x30 });
    props.push_back({ 0, dh, 0, dev_r.bottom, 0x11u, 0x0Du, 0x01, 0x31 });
    props.push_back({ 0, (int32_t)d.maxContacts, 0, (int32_t)d.maxContacts, 0, 0, 0x0D, 0x51 });
    props.push_back({ 0, 1024, 0, 1024, 0, 0, 0x0D, 0x30 });
    if (d.pointerType == PT_PEN_) {
        props.push_back({ -90, 90, -90, 90, 0x14u, 0, 0x0D, 0x3D });   /* X Tilt */
        props.push_back({ -90, 90, -90, 90, 0x14u, 0, 0x0D, 0x3E });   /* Y Tilt */
    } else {
        props.push_back({ 0, dw, 0, dev_r.right, 0x11u, 0x0Du, 0x0D, 0x48 });   /* Width */
        props.push_back({ 0, dh, 0, dev_r.bottom, 0x11u, 0x0Du, 0x0D, 0x49 });  /* Height */
    }
}

} /* namespace */

/* ---- Internal hooks for user32_window.cpp / user32_events.cpp ---- */
void tt_user32::pointer_window_destroyed(HWND h)
{
    if (!h) return;
    if (__atomic_load_n(&g_gesture_cfgs_live, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&gesture_lock);
        for (size_t i = 0; i < gesture_cfgs.size(); ) {
            if (gesture_cfgs[i].hwnd == h) {
                gesture_cfgs[i] = std::move(gesture_cfgs.back());
                gesture_cfgs.pop_back();
            } else i++;
        }
        __atomic_store_n(&g_gesture_cfgs_live, gesture_cfgs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&gesture_lock);
    }

    if (__atomic_load_n(&g_ptr_win_live, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&pointer_lock);
        for (size_t i = 0; i < dev_notify_windows.size(); ) {
            if (dev_notify_windows[i].hwnd == h) {
                dev_notify_windows[i] = dev_notify_windows.back();
                dev_notify_windows.pop_back();
            } else i++;
        }
        for (size_t i = 0; i < ptp_windows.size(); ) {
            if (ptp_windows[i].hwnd == h) {
                ptp_windows[i] = ptp_windows.back();
                ptp_windows.pop_back();
            } else i++;
        }
        ptr_sync_win_live_locked();
        pthread_mutex_unlock(&pointer_lock);
    }
}

void tt_user32::pointer_defwndproc_touch(LPARAM lp)
{
    if (!lp) return;
    pthread_mutex_lock(&pointer_lock);
    touch_handles.erase((HANDLE)(uintptr_t)lp);
    pthread_mutex_unlock(&pointer_lock);
}

void tt_user32::pointer_note_retrieved(uint32_t frame_id, uint16_t pointer_id)
{
    tls_ptr_frame_id = frame_id;
    tls_ptr_id = pointer_id;
}

void tt_user32::pointer_record_mouse(HWND target, POINT pt, DWORD mouse_flags, DWORD mouse_data)
{
    if (__atomic_load_n(&mouse_in_pointer_state, __ATOMIC_ACQUIRE) != 1) return;
    if ((mouse_flags & (0x0080u | 0x0100u)) && !(mouse_data & 3u) &&
        !(mouse_flags & (0x0001u | 0x0002u | 0x0004u | 0x0008u | 0x0010u | 0x0020u | 0x0040u)))
        return;
    if (!target) target = window_from_point(pt);
    uint64_t now_qpc = tt_qpc_fast_100ns();
    DWORD now_ms = (DWORD)((now_qpc + tt_tick_offset_100ns) / 10000);
    RECT disp_r = virtual_desktop_rect();
    int64_t disp_w = (int64_t)disp_r.right - (int64_t)disp_r.left; if (disp_w <= 0) disp_w = 1920;
    int64_t disp_h = (int64_t)disp_r.bottom - (int64_t)disp_r.top; if (disp_h <= 0) disp_h = 1080;
    typedef UINT (WINAPI *gdfs_t)(void);
    static void *s_gdfs = nullptr;
    auto pGdfs = (gdfs_t)tt_cached_builtin(&s_gdfs, "user32", "GetDpiForSystem");
    UINT dpi = pGdfs ? pGdfs() : 96u;
    if (!dpi) dpi = 96u;
    int64_t dev_w = (disp_w * 2540) / (int64_t)dpi;
    int64_t dev_h = (disp_h * 2540) / (int64_t)dpi;
    POINT hi = { clamp_i32((((int64_t)pt.x - (int64_t)disp_r.left) * dev_w) / disp_w),
                 clamp_i32((((int64_t)pt.y - (int64_t)disp_r.top) * dev_h) / disp_h) };

    static DWORD mip_buttons = 0;
    pthread_mutex_lock(&pointer_lock);
    DWORD old_btn = mip_buttons;
    DWORD bchg = 0;
    if (mouse_flags & 0x0002u) { mip_buttons |= 0x0010u; bchg = 1; }
    if (mouse_flags & 0x0004u) { mip_buttons &= ~0x0010u; bchg = 2; }
    if (mouse_flags & 0x0008u) { mip_buttons |= 0x0020u; bchg = 3; }
    if (mouse_flags & 0x0010u) { mip_buttons &= ~0x0020u; bchg = 4; }
    if (mouse_flags & 0x0020u) { mip_buttons |= 0x0040u; bchg = 5; }
    if (mouse_flags & 0x0040u) { mip_buttons &= ~0x0040u; bchg = 6; }
    if (mouse_flags & 0x0080u) {
        if (mouse_data & 1u) { mip_buttons |= 0x0080u; bchg = 7; }
        if (mouse_data & 2u) { mip_buttons |= 0x0100u; bchg = 9; }
    }
    if (mouse_flags & 0x0100u) {
        if (mouse_data & 1u) { mip_buttons &= ~0x0080u; bchg = 8; }
        if (mouse_data & 2u) { mip_buttons &= ~0x0100u; bchg = 10; }
    }
    bool was_c = old_btn != 0, now_c = mip_buttons != 0;
    UINT wm;
    DWORD pflags = 0x00000002u /* POINTER_FLAG_INRANGE */ | mip_buttons;
    if (!was_c && now_c) { wm = 0x0246u /* WM_POINTERDOWN */; pflags |= 0x00010000u | 0x00002000u | 0x00000004u; }
    else if (was_c && !now_c) { wm = 0x0247u /* WM_POINTERUP */; pflags |= 0x00040000u; }
    else if (now_c) { wm = 0x0245u /* WM_POINTERUPDATE */; pflags |= 0x00020000u | 0x00000004u; }
    else { wm = 0x0245u /* WM_POINTERUPDATE */; pflags |= 0x00020000u | 0x00002000u; }

    UINT32 fid = next_frame_id++;
    if (!fid) fid = next_frame_id++;
    PointerFrame frame;
    frame.frameId = fid;
    frame.seq = next_frame_seq++;
    frame.sourceDevice = (HANDLE)(intptr_t)-1;
    frame.pointerType = PT_MOUSE_;
    tt_window *tw = target ? tt_window_get(target) : nullptr;
    frame.owner_tid = (tw && tw->thread) ? (DWORD)tw->thread->tid : (tt_thread_has_teb() ? (DWORD)tt_current()->tid : 0u);
    FrameContact fc = {};
    fc.data.type = PT_MOUSE_;
    POINTER_INFO_ &pi = contact_pinfo(fc);
    pi.pointerType = PT_MOUSE_;
    pi.pointerId = 1;
    pi.frameId = fid;
    pi.pointerFlags = pflags;
    pi.sourceDevice = (HANDLE)(intptr_t)-1;
    pi.hwndTarget = target;
    pi.ptPixelLocation = pt;
    pi.ptPixelLocationRaw = pt;
    pi.ptHimetricLocation = hi;
    pi.ptHimetricLocationRaw = hi;
    pi.dwTime = now_ms;
    pi.historyCount = 1;
    pi.PerformanceCount = now_qpc;
    pi.ButtonChangeType = bchg;
    fc.cursorId = 0;
    fc.transform = { { {1,0,0,0}, {0,1,0,0}, {0,0,1,0}, {0,0,0,1} } };
    if (!tt::try_vec_grow(frame.contacts, 1)) {
        pthread_mutex_unlock(&pointer_lock);
        return;
    }
    frame.contacts.push_back(fc);
    DWORD owner_tid = frame.owner_tid;
    if (!frame_ring.empty() && frame_ring.back().pointerType == PT_MOUSE_ && frame_ring.back().owner_tid == owner_tid) {
        frame_ring.back() = std::move(frame);
    } else {
        if (!tt::try_deque_push_ok(frame_ring)) {
            pthread_mutex_unlock(&pointer_lock);
            return;
        }
        for (size_t i = frame_ring.size(); i-- > 0; ) {
            if (frame_ring[i].pointerType == PT_MOUSE_ && frame_ring[i].owner_tid == owner_tid) {
                frame_ring.erase(frame_ring.begin() + (ptrdiff_t)i);
                break;
            }
        }
        frame_ring.push_back(std::move(frame));
    }
    pthread_mutex_unlock(&pointer_lock);
    if (tw && !tw->destroyed) {
        WPARAM wp = (WPARAM)(1u | ((pflags & 0xFFFFu) << 16));
        LPARAM lp = (LPARAM)(((pt.y & 0xFFFF) << 16) | (pt.x & 0xFFFF));
        queue_post(tw->thread, target, wm, wp, lp, false, QS_POINTER_, 0, fid, input_src_pack(IMDT_MOUSE_, in_send_input ? IMO_INJECTED_ : IMO_HARDWARE_));
    }
}

/* ---- Wayland hardware touch (wl_touch) and pen (zwp_tablet_v2) ---- */
static PointerDevice ensure_wl_pointer_device(DWORD ptype, bool *added_out)
{
    static HANDLE s_wl_touch_dev = nullptr, s_wl_pen_dev = nullptr;
    HANDLE &slot = (ptype == PT_PEN_) ? s_wl_pen_dev : s_wl_touch_dev;
    *added_out = false;
    pthread_mutex_lock(&pointer_lock);
    if (slot) {
        if (PointerDevice *d = find_device_locked(slot)) {
            PointerDevice snap = *d;
            pthread_mutex_unlock(&pointer_lock);
            return snap;
        }
    }
    PointerDevice d = {};
    if (!tt::try_vec_grow(pointer_devices, pointer_devices.size() + 1)) {
        pthread_mutex_unlock(&pointer_lock);
        return d;
    }
    d.handle = alloc_device_handle_locked();
    if (!d.handle) {
        pthread_mutex_unlock(&pointer_lock);
        return d;
    }
    d.pointerType = ptype;
    d.deviceType = ptype == PT_PEN_ ? POINTER_DEVICE_TYPE_EXTERNAL_PEN_ : POINTER_DEVICE_TYPE_TOUCH_;
    d.maxContacts = ptype == PT_PEN_ ? 1u : 10u;
    d.feedbackMode = POINTER_FEEDBACK_DEFAULT_;
    d.monitor = HMONITOR_OF(0);
    d.startingCursorId = next_cursor_id;
    d.cursorCount = ptype == PT_PEN_ ? 2u : 1u;
    next_cursor_id += d.cursorCount;
    d.synthetic = false;
    copy_wstr(d.product, 64, ptype == PT_PEN_ ? "Wayland Tablet Pen" : "Wayland Touch Screen");
    pointer_devices.push_back(d);
    slot = d.handle;
    *added_out = true;
    pthread_mutex_unlock(&pointer_lock);
    return d;
}

void tt_user_on_touch_frame(const tt_wl_touch_contact *contacts, size_t count)
{
    if (!contacts || !count) return;
    bool added = false;
    PointerDevice dev = ensure_wl_pointer_device(PT_TOUCH_, &added);
    if (!dev.handle) return;
    if (added) notify_device_change(dev.handle, PDC_ARRIVAL_);

    note_input();
    uint64_t now_qpc = tt_qpc_fast_100ns();
    DWORD now_ms = (DWORD)((now_qpc + tt_tick_offset_100ns) / 10000);
    RECT dev_r = {}, disp_r = {};
    compute_device_rects(dev, &dev_r, &disp_r);
    int64_t disp_w = (int64_t)disp_r.right - (int64_t)disp_r.left; if (disp_w <= 0) disp_w = 1920;
    int64_t disp_h = (int64_t)disp_r.bottom - (int64_t)disp_r.top; if (disp_h <= 0) disp_h = 1080;

    struct PendingPtrMsg { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; };
    struct PendingTouchMsg { HWND hwnd; UINT count; HANDLE hTouch; };
    std::vector<PendingPtrMsg> ptr_msgs;
    std::vector<PendingTouchMsg> touch_msgs;
    std::vector<HWND> targets;
    std::vector<POINT> pts;
    if (!tt::try_vec_grow(targets, count) || !tt::try_vec_grow(pts, count)) return;
    targets.assign(count, nullptr);
    pts.resize(count);
    for (size_t i = 0; i < count; i++) {
        if (!contacts[i].win) continue;
        RECT sr = {};
        tt_window_surface_rect(contacts[i].win, &sr);
        pts[i].x = sr.left + (LONG)lround(contacts[i].sx);
        pts[i].y = sr.top + (LONG)lround(contacts[i].sy);
        HWND h = window_from_point(pts[i]);
        targets[i] = h ? h : contacts[i].win->hwnd;
    }

    size_t valid_count = 0;
    for (size_t i = 0; i < count; i++) if (targets[i]) valid_count++;
    if (!valid_count) return;

    pthread_mutex_lock(&pointer_lock);
    PointerFrame frame;
    if (!tt::try_vec_grow(frame.contacts, valid_count) || !tt::try_deque_push_ok(frame_ring)) {
        pthread_mutex_unlock(&pointer_lock);
        return;
    }
    UINT32 fid = next_frame_id++;
    if (!fid) fid = next_frame_id++;
    uint64_t fseq = next_frame_seq++;
    bool had_ended = !ended_contact_keys.empty();
    bool restarted = false;
    frame.frameId = fid;
    frame.seq = fseq;
    frame.sourceDevice = dev.handle;
    frame.pointerType = PT_TOUCH_;
    frame.owner_tid = 0;
    frame_ring.push_back(std::move(frame));
    PointerFrame &stored_frame = frame_ring.back();

    for (size_t i = 0; i < count; i++) {
        if (!targets[i]) continue;
        const tt_wl_touch_contact &c = contacts[i];
        UINT32 pid = 2u + ((uint32_t)c.id & 0x3FFFu);
        UINT32 pflags = (i == 0 ? POINTER_FLAG_PRIMARY_ : 0u);
        if (c.state == 1) pflags |= POINTER_FLAG_NEW_ | POINTER_FLAG_INRANGE_ | POINTER_FLAG_INCONTACT_ | POINTER_FLAG_DOWN_;
        else if (c.state == 2) pflags |= POINTER_FLAG_UP_;
        else if (c.state == 3) pflags |= POINTER_FLAG_UP_ | POINTER_FLAG_CANCELED_;
        else pflags |= POINTER_FLAG_INRANGE_ | POINTER_FLAG_INCONTACT_ | POINTER_FLAG_UPDATE_;

        FrameContact fc = {};
        fc.data.type = PT_TOUCH_;
        POINTER_TOUCH_INFO_ &pti = fc.data.touchInfo;
        POINTER_INFO_ &pi = pti.pointerInfo;
        pi.pointerType = PT_TOUCH_;
        pi.pointerId = pid;
        pi.frameId = fid;
        pi.pointerFlags = pflags;
        pi.sourceDevice = dev.handle;
        pi.hwndTarget = targets[i];
        pi.ptPixelLocation = pts[i];
        pi.ptPixelLocationRaw = pts[i];
        pi.ptHimetricLocation.x = clamp_i32((((int64_t)pts[i].x - (int64_t)disp_r.left) * (int64_t)dev_r.right) / disp_w);
        pi.ptHimetricLocation.y = clamp_i32((((int64_t)pts[i].y - (int64_t)disp_r.top) * (int64_t)dev_r.bottom) / disp_h);
        pi.ptHimetricLocationRaw = pi.ptHimetricLocation;
        pi.dwTime = now_ms;
        pi.PerformanceCount = now_qpc;
        pi.historyCount = record_contact_locked(dev.handle, pid, PT_TOUCH_, pflags, fseq, &restarted);
        if (c.major > 0.0 || c.minor > 0.0) {
            LONG rx = std::max<LONG>(1, (LONG)lround((c.major > 0.0 ? c.major : c.minor) * 0.5));
            LONG ry = std::max<LONG>(1, (LONG)lround((c.minor > 0.0 ? c.minor : c.major) * 0.5));
            pti.touchMask |= TOUCH_MASK_CONTACTAREA_;
            pti.rcContact = { pts[i].x - rx, pts[i].y - ry, pts[i].x + rx, pts[i].y + ry };
            pti.rcContactRaw = pti.rcContact;
        }
        if (c.orientation) {
            pti.touchMask |= TOUCH_MASK_ORIENTATION_;
            pti.orientation = (UINT32)(((c.orientation % 360) + 360) % 360);
        }
        fc.cursorId = dev.startingCursorId;
        fc.transform = identity_transform();
        stored_frame.contacts.push_back(fc);

        WPARAM wp = (WPARAM)(((uint32_t)(pflags & 0xFFFFu) << 16) | (uint32_t)(pid & 0xFFFFu));
        LPARAM lp = (LPARAM)(((uint32_t)(uint16_t)pts[i].y << 16) | (uint32_t)(uint16_t)pts[i].x);
        if (tt::try_vec_grow(ptr_msgs, ptr_msgs.size() + 3)) {
            if (c.state == 1) ptr_msgs.push_back({ targets[i], WM_POINTERENTER_, wp, lp });
            ptr_msgs.push_back({ targets[i], msg_for_pointer_flags(pflags), wp, lp });
            if (c.state == 2 || c.state == 3) ptr_msgs.push_back({ targets[i], WM_POINTERLEAVE_, wp, lp });
        }
    }
    if (had_ended || restarted) reclaim_completed_frames_locked(dev.handle, fseq, restarted);

    const auto &stored = frame_ring.back().contacts;
    std::vector<HWND> seen_hw;
    for (const auto &c : stored) {
        HWND h = c.data.touchInfo.pointerInfo.hwndTarget;
        if (!h || std::find(seen_hw.begin(), seen_hw.end(), h) != seen_hw.end()) continue;
        if (!tt::try_vec_grow(seen_hw, seen_hw.size() + 1)) break;
        seen_hw.push_back(h);
        tt_window *w = tt_window_get(h);
        if (!w || !(__atomic_load_n(&w->touch, __ATOMIC_ACQUIRE) & TOUCH_REGISTERED)) continue;
        std::vector<TOUCHINPUT_> tis;
        for (const auto &sc : stored) {
            const POINTER_TOUCH_INFO_ &pti = sc.data.touchInfo;
            if (pti.pointerInfo.hwndTarget != h) continue;
            TOUCHINPUT_ ti = {};
            ti.x = clamp_i32((int64_t)pti.pointerInfo.ptPixelLocation.x * 100);
            ti.y = clamp_i32((int64_t)pti.pointerInfo.ptPixelLocation.y * 100);
            ti.hSource = pti.pointerInfo.sourceDevice;
            ti.dwID = pti.pointerInfo.pointerId;
            ti.dwFlags = touch_flags_from_pointer(pti.pointerInfo.pointerFlags);
            ti.dwMask = TOUCHINPUTMASKF_TIMEFROMSYSTEM_;
            ti.dwTime = pti.pointerInfo.dwTime;
            if (pti.touchMask & TOUCH_MASK_CONTACTAREA_) {
                ti.dwMask |= TOUCHINPUTMASKF_CONTACTAREA_;
                ti.cxContact = clamp_u32_pos(((int64_t)pti.rcContact.right - pti.rcContact.left) * 100);
                ti.cyContact = clamp_u32_pos(((int64_t)pti.rcContact.bottom - pti.rcContact.top) * 100);
            }
            if (!tt::try_vec_grow(tis, tis.size() + 1)) { tis.clear(); break; }
            tis.push_back(ti);
        }
        if (!tis.empty() && tt::try_vec_grow(touch_msgs, touch_msgs.size() + 1)) {
            UINT nti = (UINT)tis.size();
            HANDLE ht = alloc_touch_handle_locked(std::move(tis));
            if (ht) touch_msgs.push_back({ h, nti, ht });
        }
    }
    pthread_mutex_unlock(&pointer_lock);

    uint16_t ptr_src = input_src_pack(IMDT_TOUCH_, IMO_HARDWARE_);
    for (const auto &pm : ptr_msgs)
        if (tt_window *w = tt_window_get(pm.hwnd))
            queue_post(w->thread, pm.hwnd, pm.msg, pm.wp, pm.lp, false, QS_POINTER_, 0, fid, ptr_src);
    for (const auto &tm : touch_msgs) {
        tt_window *w = tt_window_get(tm.hwnd);
        if (!w || !queue_post(w->thread, tm.hwnd, WM_TOUCH_, (WPARAM)(tm.count & 0xFFFFu), (LPARAM)tm.hTouch, false, QS_TOUCH_, 0, 0, ptr_src))
            pointer_defwndproc_touch((LPARAM)tm.hTouch);
    }
}

void tt_user_on_pen_frame(const tt_wl_pen_event *ev)
{
    if (!ev || !ev->win) return;
    bool added = false;
    PointerDevice dev = ensure_wl_pointer_device(PT_PEN_, &added);
    if (!dev.handle) return;
    if (added) notify_device_change(dev.handle, PDC_ARRIVAL_);

    note_input();
    uint64_t now_qpc = tt_qpc_fast_100ns();
    DWORD now_ms = (DWORD)((now_qpc + tt_tick_offset_100ns) / 10000);
    RECT dev_r = {}, disp_r = {}, sr = {};
    compute_device_rects(dev, &dev_r, &disp_r);
    tt_window_surface_rect(ev->win, &sr);
    POINT pt = { sr.left + (LONG)lround(ev->sx), sr.top + (LONG)lround(ev->sy) };
    HWND target = window_from_point(pt);
    if (!target) target = ev->win->hwnd;
    if (!target) return;
    int64_t disp_w = (int64_t)disp_r.right - (int64_t)disp_r.left; if (disp_w <= 0) disp_w = 1920;
    int64_t disp_h = (int64_t)disp_r.bottom - (int64_t)disp_r.top; if (disp_h <= 0) disp_h = 1080;

    UINT32 pid = 0x4002u + (ev->tool_id & 0x3FFFu);
    UINT32 pflags = POINTER_FLAG_PRIMARY_;
    if (ev->flags & 0x10u) pflags |= POINTER_FLAG_NEW_;
    if (ev->flags & 0x01u) pflags |= POINTER_FLAG_INRANGE_;
    if (ev->flags & 0x02u) pflags |= POINTER_FLAG_INCONTACT_;
    if (ev->flags & 0x40u) pflags |= POINTER_FLAG_DOWN_;
    else if (ev->flags & 0x80u) pflags |= POINTER_FLAG_UP_;
    else pflags |= POINTER_FLAG_UPDATE_;

    pthread_mutex_lock(&pointer_lock);
    PointerFrame frame;
    if (!tt::try_vec_grow(frame.contacts, 1) || !tt::try_deque_push_ok(frame_ring)) {
        pthread_mutex_unlock(&pointer_lock);
        return;
    }
    UINT32 fid = next_frame_id++;
    if (!fid) fid = next_frame_id++;
    uint64_t fseq = next_frame_seq++;
    bool had_ended = !ended_contact_keys.empty();
    bool restarted = false;
    frame.frameId = fid;
    frame.seq = fseq;
    frame.sourceDevice = dev.handle;
    frame.pointerType = PT_PEN_;
    frame.owner_tid = 0;
    frame_ring.push_back(std::move(frame));

    FrameContact fc = {};
    fc.data.type = PT_PEN_;
    POINTER_PEN_INFO_ &ppi = fc.data.penInfo;
    POINTER_INFO_ &pi = ppi.pointerInfo;
    pi.pointerType = PT_PEN_;
    pi.pointerId = pid;
    pi.frameId = fid;
    pi.pointerFlags = pflags;
    pi.sourceDevice = dev.handle;
    pi.hwndTarget = target;
    pi.ptPixelLocation = pt;
    pi.ptPixelLocationRaw = pt;
    pi.ptHimetricLocation.x = clamp_i32((((int64_t)pt.x - (int64_t)disp_r.left) * (int64_t)dev_r.right) / disp_w);
    pi.ptHimetricLocation.y = clamp_i32((((int64_t)pt.y - (int64_t)disp_r.top) * (int64_t)dev_r.bottom) / disp_h);
    pi.ptHimetricLocationRaw = pi.ptHimetricLocation;
    pi.dwTime = now_ms;
    pi.PerformanceCount = now_qpc;
    pi.historyCount = record_contact_locked(dev.handle, pid, PT_PEN_, pflags, fseq, &restarted);
    if (ev->flags & 0x04u) ppi.penFlags |= PEN_FLAG_BARREL_;
    if (ev->flags & 0x08u) ppi.penFlags |= PEN_FLAG_INVERTED_ | PEN_FLAG_ERASER_;
    ppi.penMask = PEN_MASK_PRESSURE_ | PEN_MASK_ROTATION_ | PEN_MASK_TILT_X_ | PEN_MASK_TILT_Y_;
    ppi.pressure = (ev->pressure * 1024u + 32767u) / 65535u;
    if (ppi.pressure > 1024u) ppi.pressure = 1024u;
    ppi.rotation = ev->rotation % 360u;
    ppi.tiltX = ev->tilt_x;
    ppi.tiltY = ev->tilt_y;
    fc.cursorId = (ppi.penFlags & PEN_FLAG_ERASER_) ? dev.startingCursorId + 1u : dev.startingCursorId;
    fc.transform = identity_transform();
    frame_ring.back().contacts.push_back(fc);
    if (had_ended || restarted) reclaim_completed_frames_locked(dev.handle, fseq, restarted);
    pthread_mutex_unlock(&pointer_lock);

    if (tt_window *w = tt_window_get(target)) {
        WPARAM wp = (WPARAM)(((uint32_t)(pflags & 0xFFFFu) << 16) | (uint32_t)(pid & 0xFFFFu));
        LPARAM lp = (LPARAM)(((uint32_t)(uint16_t)pt.y << 16) | (uint32_t)(uint16_t)pt.x);
        uint16_t ptr_src = input_src_pack(IMDT_PEN_, IMO_HARDWARE_);
        if (ev->flags & 0x10u) queue_post(w->thread, target, WM_POINTERENTER_, wp, lp, false, QS_POINTER_, 0, fid, ptr_src);
        if (ev->flags & 0x40u) queue_post(w->thread, target, WM_POINTERDOWN_, wp, lp, false, QS_POINTER_, 0, fid, ptr_src);
        else if (ev->flags & 0x80u) queue_post(w->thread, target, WM_POINTERUP_, wp, lp, false, QS_POINTER_, 0, fid, ptr_src);
        else if (!(ev->flags & 0x20u)) queue_post(w->thread, target, WM_POINTERUPDATE_, wp, lp, false, QS_POINTER_, 0, fid, ptr_src);
        if (ev->flags & 0x20u) queue_post(w->thread, target, WM_POINTERLEAVE_, wp, lp, false, QS_POINTER_, 0, fid, ptr_src);
    }
}

/* ---- Mouse-in-Pointer ---- */
static WINAPI BOOL tt_EnableMouseInPointer(BOOL fEnable)
{
    int want = fEnable ? 1 : 0;
    int expected = -1;
    if (__atomic_compare_exchange_n(&mouse_in_pointer_state, &expected, want, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return TRUE;
    if (expected == want) return TRUE;
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}

static WINAPI BOOL tt_IsMouseInPointerEnabled(void)
{
    return __atomic_load_n(&mouse_in_pointer_state, __ATOMIC_ACQUIRE) == 1 ? TRUE : FALSE;
}

/* ---- Pointer Device Queries ---- */
static __attribute__((noinline)) BOOL get_pointer_devices_body(UINT32 *deviceCount, void *pointerDevices)
{
    NTSTATUS pst = 0;
    UINT32 cap = 0;
    if (!tt_probe_write_range(deviceCount, sizeof *deviceCount, &pst) || !tt_peek_copy(&cap, deviceCount, sizeof cap)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    pthread_mutex_lock(&pointer_lock);
    std::vector<PointerDevice> snap = pointer_devices;
    pthread_mutex_unlock(&pointer_lock);
    UINT32 total = (UINT32)snap.size();
    if (!pointerDevices) {
        if (!tt_poke_copy(deviceCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (cap < total) {
        if (!tt_poke_copy(deviceCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (total && !tt_probe_write_range(pointerDevices, (size_t)total * sizeof(POINTER_DEVICE_INFO_), &pst)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    for (UINT32 i = 0; i < total; i++) {
        POINTER_DEVICE_INFO_ di;
        fill_device_info(snap[i], &di);
        if (!tt_poke_copy((uint8_t *)pointerDevices + i * sizeof(POINTER_DEVICE_INFO_), &di, sizeof di)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    if (!tt_poke_copy(deviceCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDevices(UINT32 *deviceCount, void *pointerDevices)
{
    if (!deviceCount) return no_pointer();
    return get_pointer_devices_body(deviceCount, pointerDevices);
}

static __attribute__((noinline)) BOOL get_pointer_device_body(HANDLE device, void *pointerDevice)
{
    if (!tt_mem_writable(pointerDevice, sizeof(POINTER_DEVICE_INFO_))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device);
    if (!d) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    POINTER_DEVICE_INFO_ di;
    fill_device_info(*d, &di);
    pthread_mutex_unlock(&pointer_lock);
    if (!tt_poke_copy(pointerDevice, &di, sizeof di)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDevice(HANDLE device, void *pointerDevice)
{
    if (!device || !pointerDevice) return no_pointer();
    return get_pointer_device_body(device, pointerDevice);
}

static __attribute__((noinline)) BOOL get_pointer_device_properties_body(HANDLE device, UINT32 *propertyCount, void *pointerProperties)
{
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device);
    if (!d) { pthread_mutex_unlock(&pointer_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    PointerDevice snap = *d;
    pthread_mutex_unlock(&pointer_lock);

    NTSTATUS pst = 0;
    UINT32 cap = 0;
    if (!tt_probe_write_range(propertyCount, sizeof *propertyCount, &pst) || !tt_peek_copy(&cap, propertyCount, sizeof cap)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }

    std::vector<POINTER_DEVICE_PROPERTY_> props;
    build_device_properties(snap, props);
    UINT32 total = (UINT32)props.size();
    if (!pointerProperties) {
        if (!tt_poke_copy(propertyCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (cap < total) {
        if (!tt_poke_copy(propertyCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (total && !tt_probe_write_range(pointerProperties, (size_t)total * sizeof(POINTER_DEVICE_PROPERTY_), &pst)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (total && !tt_poke_copy(pointerProperties, props.data(), total * sizeof(POINTER_DEVICE_PROPERTY_))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!tt_poke_copy(propertyCount, &total, sizeof total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDeviceProperties(HANDLE device, UINT32 *propertyCount, void *pointerProperties)
{
    if (!propertyCount) return no_pointer();
    if (!device) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return get_pointer_device_properties_body(device, propertyCount, pointerProperties);
}

static __attribute__((noinline)) BOOL get_pointer_device_rects_body(HANDLE device, RECT *pointerDeviceRect, RECT *displayRect)
{
    if (!tt_mem_writable(pointerDeviceRect, sizeof *pointerDeviceRect) ||
        !tt_mem_writable(displayRect, sizeof *displayRect))
        return no_pointer();
    if (device == (HANDLE)(intptr_t)-1) {
        /* Win11 virtual mouse-in-pointer device: display = virtual screen rect, device = himetric (2540/system_dpi) */
        RECT disp_r = virtual_desktop_rect();
        typedef UINT (WINAPI *gdfs_t)(void);
        typedef HANDLE (WINAPI *stdac_t)(HANDLE);
        static void *s_gdfs = nullptr, *s_stdac = nullptr;
        auto pGdfs = (gdfs_t)tt_cached_builtin(&s_gdfs, "user32", "GetDpiForSystem");
        auto pStdac = (stdac_t)tt_cached_builtin(&s_stdac, "user32", "SetThreadDpiAwarenessContext");
        HANDLE prev_ctx = pStdac ? pStdac((HANDLE)(intptr_t)-2 /* DPI_AWARENESS_CONTEXT_SYSTEM_AWARE */) : nullptr;
        UINT dpi = pGdfs ? pGdfs() : 96u;
        if (!dpi) dpi = 96u;
        RECT sys_virt = virtual_desktop_rect();
        if (pStdac && prev_ctx) pStdac(prev_ctx);
        int64_t vx = (int64_t)sys_virt.right - (int64_t)sys_virt.left;
        int64_t vy = (int64_t)sys_virt.bottom - (int64_t)sys_virt.top;
        RECT dev_r = { 0, 0, clamp_i32((vx * 2540) / (int64_t)dpi), clamp_i32((vy * 2540) / (int64_t)dpi) };
        if (!tt_poke_copy(pointerDeviceRect, &dev_r, sizeof dev_r) || !tt_poke_copy(displayRect, &disp_r, sizeof disp_r)) return no_pointer();
        return TRUE;
    }
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device);
    if (!d) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    PointerDevice snap = *d;
    pthread_mutex_unlock(&pointer_lock);

    RECT dev_r = {}, disp_r = {};
    compute_device_rects(snap, &dev_r, &disp_r);
    if (!tt_poke_copy(pointerDeviceRect, &dev_r, sizeof dev_r) || !tt_poke_copy(displayRect, &disp_r, sizeof disp_r)) return no_pointer();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDeviceRects(HANDLE device, RECT *pointerDeviceRect, RECT *displayRect)
{
    if (!device || !pointerDeviceRect || !displayRect) return no_pointer();
    return get_pointer_device_rects_body(device, pointerDeviceRect, displayRect);
}

static __attribute__((noinline)) BOOL get_pointer_device_cursors_body(HANDLE device, UINT32 *cursorCount, void *deviceCursors)
{
    UINT32 cap = 0;
    if (!tt_mem_writable(cursorCount, sizeof *cursorCount) || !tt_peek_copy(&cap, cursorCount, sizeof cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device);
    if (!d) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    UINT32 start_id = d->startingCursorId;
    UINT32 total = d->cursorCount;
    pthread_mutex_unlock(&pointer_lock);

    if (!deviceCursors) {
        if (!tt_poke_copy(cursorCount, &total, sizeof total)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (cap < total) {
        if (!tt_poke_copy(cursorCount, &total, sizeof total)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    size_t bytes = 0;
    if (total && (!tt::checked_mul((size_t)total, sizeof(POINTER_DEVICE_CURSOR_INFO_), &bytes) ||
                  !tt_mem_writable(deviceCursors, bytes))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    for (UINT32 i = 0; i < total; i++) {
        POINTER_DEVICE_CURSOR_INFO_ ci = { start_id + i, i == 0 ? POINTER_DEVICE_CURSOR_TYPE_TIP_ : POINTER_DEVICE_CURSOR_TYPE_ERASER_ };
        if (!tt_poke_copy((uint8_t *)deviceCursors + i * sizeof(ci), &ci, sizeof ci)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (!tt_poke_copy(cursorCount, &total, sizeof total)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDeviceCursors(HANDLE device, UINT32 *cursorCount, void *deviceCursors)
{
    if (!device || !cursorCount) return no_pointer();
    return get_pointer_device_cursors_body(device, cursorCount, deviceCursors);
}

static WINAPI __attribute__((noinline)) BOOL register_pointer_device_notifications_body(HWND h, BOOL notifyRange)
{
    pthread_mutex_lock(&pointer_lock);
    for (size_t i = 0; i < dev_notify_windows.size(); ) {
        if (!tt_window_get(dev_notify_windows[i].hwnd)) {
            dev_notify_windows[i] = dev_notify_windows.back();
            dev_notify_windows.pop_back();
        } else i++;
    }
    for (auto &e : dev_notify_windows) {
        if (e.hwnd == h) { e.notifyRange = notifyRange != 0; ptr_sync_win_live_locked(); pthread_mutex_unlock(&pointer_lock); return TRUE; }
    }
    if (!tt::try_vec_grow(dev_notify_windows, dev_notify_windows.size() + 1)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    dev_notify_windows.push_back({ h, notifyRange != 0 });
    ptr_sync_win_live_locked();
    pthread_mutex_unlock(&pointer_lock);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_RegisterPointerDeviceNotifications(HWND h, BOOL notifyRange)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return register_pointer_device_notifications_body(h, notifyRange);
}

/* ---- Pointer Info / Frame / History Queries ---- */
static __attribute__((noinline)) BOOL get_pointer_type_body(UINT32 id, DWORD *type)
{
    if (!tt_mem_writable(type, sizeof *type)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    pthread_mutex_lock(&pointer_lock);
    size_t ci = 0;
    int fi = find_latest_frame_locked(id, PT_POINTER_, &ci);
    if (fi >= 0) {
        DWORD pt = contact_pinfo(frame_ring[(size_t)fi].contacts[ci]).pointerType;
        pthread_mutex_unlock(&pointer_lock);
        if (!tt_poke(type, pt)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    pthread_mutex_unlock(&pointer_lock);
    return no_pointer();
}
/* Pointer id 1 is always the mouse on Windows, so GetPointerType(1) succeeds even with no pointer message in flight. */
static WINAPI TT_NOSP BOOL tt_GetPointerType(UINT32 id, DWORD *type)
{
    if (!id || !type) return no_pointer();
    if (id == 1) {
        if (!tt_poke(type, (DWORD)PT_MOUSE_)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    return get_pointer_type_body(id, type);
}

static WINAPI BOOL tt_GetPointerInfo(UINT32 id, void *info) { return query_single_pointer(id, PT_POINTER_, info); }
static WINAPI BOOL tt_GetPointerTouchInfo(UINT32 id, void *info) { return query_single_pointer(id, PT_TOUCH_, info); }
static WINAPI BOOL tt_GetPointerPenInfo(UINT32 id, void *info) { return query_single_pointer(id, PT_PEN_, info); }
static WINAPI BOOL tt_GetPointerTouchpadInfo(UINT32 id, void *info) { return query_single_pointer(id, PT_TOUCHPAD_, info); }

static WINAPI BOOL tt_GetPointerInfoHistory(UINT32 id, UINT32 *count, void *info) { return query_pointer_history(id, PT_POINTER_, count, info); }
static WINAPI BOOL tt_GetPointerTouchInfoHistory(UINT32 id, UINT32 *count, void *info) { return query_pointer_history(id, PT_TOUCH_, count, info); }
static WINAPI BOOL tt_GetPointerPenInfoHistory(UINT32 id, UINT32 *count, void *info) { return query_pointer_history(id, PT_PEN_, count, info); }
static WINAPI BOOL tt_GetPointerTouchpadInfoHistory(UINT32 id, UINT32 *count, void *info) { return query_pointer_history(id, PT_TOUCHPAD_, count, info); }

static WINAPI BOOL tt_GetPointerFrameInfo(UINT32 id, UINT32 *count, void *info) { return query_pointer_frame(id, PT_POINTER_, count, info); }
static WINAPI BOOL tt_GetPointerFrameTouchInfo(UINT32 id, UINT32 *count, void *info) { return query_pointer_frame(id, PT_TOUCH_, count, info); }
static WINAPI BOOL tt_GetPointerFramePenInfo(UINT32 id, UINT32 *count, void *info) { return query_pointer_frame(id, PT_PEN_, count, info); }
static WINAPI BOOL tt_GetPointerFrameTouchpadInfo(UINT32 id, UINT32 *count, void *info) { return query_pointer_frame(id, PT_TOUCHPAD_, count, info); }

static WINAPI BOOL tt_GetPointerFrameInfoHistory(UINT32 id, UINT32 *entries, UINT32 *pointers, void *info)
{ return query_pointer_frame_history(id, PT_POINTER_, entries, pointers, info); }
static WINAPI BOOL tt_GetPointerFrameTouchInfoHistory(UINT32 id, UINT32 *entries, UINT32 *pointers, void *info)
{ return query_pointer_frame_history(id, PT_TOUCH_, entries, pointers, info); }
static WINAPI BOOL tt_GetPointerFramePenInfoHistory(UINT32 id, UINT32 *entries, UINT32 *pointers, void *info)
{ return query_pointer_frame_history(id, PT_PEN_, entries, pointers, info); }
static WINAPI BOOL tt_GetPointerFrameTouchpadInfoHistory(UINT32 id, UINT32 *entries, UINT32 *pointers, void *info)
{ return query_pointer_frame_history(id, PT_TOUCHPAD_, entries, pointers, info); }

static __attribute__((noinline)) BOOL get_pointer_device_zero_dword_body(HANDLE device, DWORD *out)
{
    if (!tt_mem_writable(out, sizeof *out)) return no_pointer();
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device);
    pthread_mutex_unlock(&pointer_lock);
    if (!d) return no_pointer();
    if (!tt_poke(out, (DWORD)0)) return no_pointer();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerDeviceInputSpace(HANDLE device, DWORD *pInputSpace)
{
    if (!device || !pInputSpace) return no_pointer();
    return get_pointer_device_zero_dword_body(device, pInputSpace);
}

static WINAPI TT_NOSP BOOL tt_GetPointerDeviceOrientation(HANDLE device, DWORD *pOrientation)
{
    if (!device || !pOrientation) return no_pointer();
    return get_pointer_device_zero_dword_body(device, pOrientation);
}

static BOOL query_frame_times_common(UINT32 pointerId, UINT32 entriesCount, uint64_t *outTimes)
{
    if (!pointerId || !entriesCount || !outTimes) return no_pointer();
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)entriesCount, sizeof(uint64_t), &bytes))
        return no_pointer();
    pthread_mutex_lock(&pointer_lock);
    std::vector<const FrameContact *> hist;
    collect_pointer_history_locked(pointerId, PT_POINTER_, hist);
    if (hist.empty() || entriesCount > hist.size()) {
        pthread_mutex_unlock(&pointer_lock);
        return no_pointer();
    }
    std::unique_ptr<uint64_t[]> times(new (std::nothrow) uint64_t[entriesCount]);
    if (!times) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT32 i = 0; i < entriesCount; i++)
        times[i] = contact_pinfo(*hist[i]).PerformanceCount;
    pthread_mutex_unlock(&pointer_lock);
    if (!tt_mem_writable(outTimes, bytes) || !tt_poke_copy(outTimes, times.get(), bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetPointerFrameArrivalTimes(UINT32 pointerId, UINT32 entriesCount, uint64_t *arrivalTimes)
{
    return query_frame_times_common(pointerId, entriesCount, arrivalTimes);
}

static WINAPI BOOL tt_GetPointerFrameTimes(UINT32 pointerId, UINT32 entriesCount, uint64_t *frameTimes)
{
    return query_frame_times_common(pointerId, entriesCount, frameTimes);
}

static __attribute__((noinline)) BOOL mit_synthesize_touch_body(const void *pTouchInput)
{
    POINTER_TOUCH_INFO_ pti = {};
    if (!tt_peek_copy(&pti, pTouchInput, sizeof pti)) return no_pointer();
    if (pti.pointerInfo.pointerType != PT_TOUCH_) return no_pointer();
    pthread_mutex_lock(&pointer_lock);
    if (!touch_inj_ready) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_READY_);
        return FALSE;
    }
    PointerDevice snap = touch_inj_dev;
    pthread_mutex_unlock(&pointer_lock);
    std::vector<POINTER_TYPE_INFO_> items(1);
    memset(&items[0], 0, sizeof items[0]);
    items[0].type = PT_TOUCH_;
    items[0].touchInfo = pti;
    return inject_frame(snap, items);
}
static WINAPI TT_NOSP BOOL tt_MITSynthesizeTouchInput(const void *pTouchInput)
{
    if (!pTouchInput) return no_pointer();
    return mit_synthesize_touch_body(pTouchInput);
}

static WINAPI BOOL tt_RegisterPrecisionTouchpadThread(DWORD flags)
{
    if (flags & ~0xFFFFu) return no_pointer();
    tls_ptp_thread_flags = flags;
    return TRUE;
}

static WINAPI __attribute__((noinline)) BOOL register_ptp_window_body(HWND hwnd, DWORD flags)
{
    pthread_mutex_lock(&pointer_lock);
    for (size_t i = 0; i < ptp_windows.size(); ) {
        if (!tt_window_get(ptp_windows[i].hwnd)) {
            ptp_windows[i] = ptp_windows.back();
            ptp_windows.pop_back();
        } else i++;
    }
    for (auto &e : ptp_windows) {
        if (e.hwnd == hwnd) { e.flags = flags; ptr_sync_win_live_locked(); pthread_mutex_unlock(&pointer_lock); return TRUE; }
    }
    if (!tt::try_vec_grow(ptp_windows, ptp_windows.size() + 1)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ptp_windows.push_back({ hwnd, flags });
    ptr_sync_win_live_locked();
    pthread_mutex_unlock(&pointer_lock);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_RegisterPrecisionTouchpadWindow(HWND hwnd, DWORD flags)
{
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (flags & ~0xFFFFu) return no_pointer();
    return register_ptp_window_body(hwnd, flags);
}

static __attribute__((noinline)) BOOL rim_enable_monitor_map_body(HANDLE hRim, HANDLE hDevice, HMONITOR hMonitor)
{
    if (hMonitor) {
        int mi = monitor_index(hMonitor);
        if (mi < 0 || mi >= tt_wl_monitor_count()) return no_pointer();
    }
    pthread_mutex_lock(&pointer_lock);
    bool updated = false;
    for (auto &e : rim_monitor_maps) {
        if (e.hRim == hRim && e.hDevice == hDevice) {
            e.hMonitor = hMonitor;
            updated = true;
            break;
        }
    }
    if (!updated) {
        if (!tt::try_vec_grow(rim_monitor_maps, rim_monitor_maps.size() + 1)) {
            pthread_mutex_unlock(&pointer_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        rim_monitor_maps.push_back({ hRim, hDevice, hMonitor });
    }
    if (PointerDevice *d = find_device_locked(hDevice)) {
        d->monitor = hMonitor ? hMonitor : HMONITOR_OF(0);
    }
    pthread_mutex_unlock(&pointer_lock);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_RIMEnableMonitorMappingForDevice(HANDLE hRim, HANDLE hDevice, HMONITOR hMonitor)
{
    if (!hDevice) return no_pointer();
    return rim_enable_monitor_map_body(hRim, hDevice, hMonitor);
}

static __attribute__((noinline)) BOOL get_pointer_cursor_id_body(UINT32 pointerId, UINT32 *cursorId)
{
    if (!tt_mem_writable(cursorId, sizeof *cursorId)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    pthread_mutex_lock(&pointer_lock);
    size_t ci = 0;
    int fi = find_latest_frame_locked(pointerId, PT_POINTER_, &ci);
    if (fi < 0) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    UINT32 cid = frame_ring[(size_t)fi].contacts[ci].cursorId;
    pthread_mutex_unlock(&pointer_lock);
    if (!tt_poke(cursorId, cid)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerCursorId(UINT32 pointerId, UINT32 *cursorId)
{
    if (!pointerId || !cursorId) return no_pointer();
    return get_pointer_cursor_id_body(pointerId, cursorId);
}

static __attribute__((noinline)) BOOL get_pointer_input_transform_body(UINT32 pointerId, UINT32 historyCount, void *inputTransform)
{
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)historyCount, sizeof(INPUT_TRANSFORM_), &bytes))
        return no_pointer();
    pthread_mutex_lock(&pointer_lock);
    std::vector<const FrameContact *> hist;
    collect_pointer_history_locked(pointerId, PT_POINTER_, hist);
    if (hist.empty() || historyCount > hist.size()) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    std::unique_ptr<INPUT_TRANSFORM_[]> out(new (std::nothrow) INPUT_TRANSFORM_[historyCount]);
    if (!out) { pthread_mutex_unlock(&pointer_lock); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (UINT32 i = 0; i < historyCount; i++) out[i] = hist[i]->transform;
    pthread_mutex_unlock(&pointer_lock);
    if (!tt_mem_writable(inputTransform, bytes) || !tt_poke_copy(inputTransform, out.get(), bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPointerInputTransform(UINT32 pointerId, UINT32 historyCount, void *inputTransform)
{
    if (!pointerId || !historyCount || !inputTransform) return no_pointer();
    return get_pointer_input_transform_body(pointerId, historyCount, inputTransform);
}

static WINAPI __attribute__((noinline)) BOOL get_raw_pointer_device_data_body(UINT32 pointerId, UINT32 historyCount, UINT32 propertiesCount,
                                                                              const void *pProperties, LONG *pValues)
{
    size_t total_cells = 0, prop_bytes = 0, val_bytes = 0;
    if (!tt::checked_mul((size_t)historyCount, (size_t)propertiesCount, &total_cells) ||
        !tt::checked_mul((size_t)propertiesCount, sizeof(POINTER_DEVICE_PROPERTY_), &prop_bytes) ||
        !tt::checked_mul(total_cells, sizeof(LONG), &val_bytes)) {
        return no_pointer();
    }

    /* Validate pointerId and historyCount BEFORE allocating/copying caller property descriptors. */
    std::unique_ptr<FrameContact[]> snap;
    pthread_mutex_lock(&pointer_lock);
    std::vector<const FrameContact *> hist;
    collect_pointer_history_locked(pointerId, PT_POINTER_, hist);
    if (hist.empty() || historyCount > hist.size()) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    snap.reset(new (std::nothrow) FrameContact[historyCount]);
    if (!snap) { pthread_mutex_unlock(&pointer_lock); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (UINT32 h = 0; h < historyCount; h++) snap[h] = *hist[h];
    pthread_mutex_unlock(&pointer_lock);

    if (!tt_mem_readable(pProperties, prop_bytes) ||
        !tt_mem_writable(pValues, val_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    std::unique_ptr<POINTER_DEVICE_PROPERTY_[]> props(new (std::nothrow) POINTER_DEVICE_PROPERTY_[propertiesCount]);
    std::unique_ptr<LONG[]> vals(new (std::nothrow) LONG[total_cells]());
    if (!props || !vals) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(props.get(), pProperties, prop_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }

    for (UINT32 h = 0; h < historyCount; h++) {
        const FrameContact &c = snap[h];
        const POINTER_INFO_ &pi = contact_pinfo(c);
        for (UINT32 p = 0; p < propertiesCount; p++) {
            LONG v = 0;
            USHORT page = props[p].usagePageId, usage = props[p].usageId;
            if (page == 0x01 && usage == 0x30) v = pi.ptPixelLocationRaw.x;
            else if (page == 0x01 && usage == 0x31) v = pi.ptPixelLocationRaw.y;
            else if (page == 0x0D && usage == 0x51) v = (LONG)pi.pointerId;
            else if (page == 0x0D && usage == 0x30)
                v = c.data.type == PT_PEN_ ? (LONG)c.data.penInfo.pressure : (LONG)c.data.touchInfo.pressure;
            else if (page == 0x0D && usage == 0x3D && c.data.type == PT_PEN_) v = c.data.penInfo.tiltX;
            else if (page == 0x0D && usage == 0x3E && c.data.type == PT_PEN_) v = c.data.penInfo.tiltY;
            else if (page == 0x0D && usage == 0x48 && c.data.type == PT_TOUCH_)
                v = clamp_i32((int64_t)c.data.touchInfo.rcContactRaw.right - (int64_t)c.data.touchInfo.rcContactRaw.left);
            else if (page == 0x0D && usage == 0x49 && c.data.type == PT_TOUCH_)
                v = clamp_i32((int64_t)c.data.touchInfo.rcContactRaw.bottom - (int64_t)c.data.touchInfo.rcContactRaw.top);
            vals[(size_t)h * propertiesCount + p] = v;
        }
    }
    if (!tt_poke_copy(pValues, vals.get(), val_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetRawPointerDeviceData(UINT32 pointerId, UINT32 historyCount, UINT32 propertiesCount,
                                                      const void *pProperties, LONG *pValues)
{
    if (!pointerId || !historyCount || !propertiesCount || !pProperties || !pValues) return no_pointer();
    return get_raw_pointer_device_data_body(pointerId, historyCount, propertiesCount, pProperties, pValues);
}

static __attribute__((noinline)) BOOL skip_pointer_frame_messages_body(UINT32 pointerId)
{
    uint32_t target_fid = 0;
    if (tls_ptr_frame_id && pointerId == (UINT32)tls_ptr_id) {
        target_fid = tls_ptr_frame_id;
    } else {
        pthread_mutex_lock(&pointer_lock);
        size_t ci = 0;
        int fi = find_latest_frame_locked(pointerId, PT_POINTER_, &ci);
        if (fi >= 0) target_fid = frame_ring[(size_t)fi].frameId;
        pthread_mutex_unlock(&pointer_lock);
        if (!target_fid) return no_pointer();
    }

    /* Remove only unretrieved WM_POINTER* messages tagged with this exact frameId from the calling thread's queue. */
    struct tt_msgq *q = queue_of(tt_ensure_thread());
    msgq_lock(q);
    if (msgq_n(q, QS_POINTER_))
        msgq_drop_if(q, [&](int r) {
            return (q->e[r].qs & QS_POINTER_) && q->e[r].pointer_frame_id == target_fid &&
                   q->e[r].msg.message >= WM_NCPOINTERUPDATE_ && q->e[r].msg.message <= WM_POINTERHWHEEL_;
        });
    if (!msgq_n(q, QS_POINTER_)) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_POINTER_, __ATOMIC_ACQ_REL);
    msgq_unlock(q);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SkipPointerFrameMessages(UINT32 pointerId)
{
    if (!pointerId) return no_pointer();
    return skip_pointer_frame_messages_body(pointerId);
}

/* ---- Touch Injection ---- */
static WINAPI BOOL tt_InitializeTouchInjection(UINT32 maxCount, DWORD dwMode)
{
    if (!maxCount || maxCount > MAX_TOUCH_COUNT_) return no_pointer();
    if (dwMode != TOUCH_FEEDBACK_DEFAULT_ && dwMode != TOUCH_FEEDBACK_INDIRECT_ && dwMode != TOUCH_FEEDBACK_NONE_)
        return no_pointer();

    pthread_mutex_lock(&pointer_lock);
    if (!touch_inj_ready) {
        touch_inj_dev.handle = alloc_device_handle_locked();
        touch_inj_dev.startingCursorId = next_cursor_id++;
    }
    touch_inj_dev.pointerType = PT_TOUCH_;
    touch_inj_dev.deviceType = POINTER_DEVICE_TYPE_TOUCH_;
    touch_inj_dev.maxContacts = maxCount;
    touch_inj_dev.feedbackMode = dwMode;
    touch_inj_dev.monitor = HMONITOR_OF(0);
    touch_inj_dev.deviceWidth = 0;
    touch_inj_dev.deviceHeight = 0;
    touch_inj_dev.options = 0;
    touch_inj_dev.cursorCount = 1;
    touch_inj_dev.synthetic = false;
    copy_wstr(touch_inj_dev.product, 64, "Microsoft Touch Injection");
    touch_inj_ready = true;
    pthread_mutex_unlock(&pointer_lock);
    return TRUE;
}

static __attribute__((noinline)) BOOL inject_touch_input_body(UINT32 count, const void *contacts)
{
    pthread_mutex_lock(&pointer_lock);
    if (!touch_inj_ready) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_READY_);
        return FALSE;
    }
    if (count > touch_inj_dev.maxContacts) {
        pthread_mutex_unlock(&pointer_lock);
        return no_pointer();
    }
    PointerDevice snap = touch_inj_dev;
    pthread_mutex_unlock(&pointer_lock);

    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(POINTER_TOUCH_INFO_), &bytes) ||
        !tt_mem_readable(contacts, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    std::vector<POINTER_TYPE_INFO_> items;
    if (!tt::try_vec_grow(items, count)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    items.resize(count);
    for (UINT32 i = 0; i < count; i++) {
        memset(&items[i], 0, sizeof items[i]);
        items[i].type = PT_TOUCH_;
        if (!tt_peek_copy(&items[i].touchInfo, (const uint8_t *)contacts + i * sizeof(POINTER_TOUCH_INFO_), sizeof(POINTER_TOUCH_INFO_))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (items[i].touchInfo.pointerInfo.pointerType != PT_TOUCH_) return no_pointer();
    }
    return inject_frame(snap, items);
}
static WINAPI TT_NOSP BOOL tt_InjectTouchInput(UINT32 count, const void *contacts)
{
    if (!count || !contacts) return no_pointer();
    return inject_touch_input_body(count, contacts);
}

/* ---- Synthetic Pointer Devices ---- */
static WINAPI __attribute__((noinline)) HANDLE create_synthetic_device_body(DWORD pointerType, ULONG maxCount, DWORD feedbackMode,
                                                                            HMONITOR hMonitor, ULONG devW, ULONG devH, DWORD options)
{
    if (hMonitor) {
        int mi = monitor_index(hMonitor);
        if (mi < 0 || mi >= tt_wl_monitor_count()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
    }

    pthread_mutex_lock(&pointer_lock);
    if (!tt::try_vec_grow(pointer_devices, pointer_devices.size() + 1)) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    PointerDevice d = {};
    d.handle = alloc_device_handle_locked();
    if (!d.handle) {
        pthread_mutex_unlock(&pointer_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    d.pointerType = pointerType;
    d.deviceType = pointerType == PT_PEN_ ? POINTER_DEVICE_TYPE_EXTERNAL_PEN_ :
                   pointerType == PT_TOUCHPAD_ ? POINTER_DEVICE_TYPE_TOUCH_PAD_ : POINTER_DEVICE_TYPE_TOUCH_;
    d.maxContacts = maxCount;
    d.feedbackMode = feedbackMode;
    d.monitor = hMonitor ? hMonitor : HMONITOR_OF(0);
    d.deviceWidth = devW;
    d.deviceHeight = devH;
    d.options = options;
    d.cursorCount = pointerType == PT_PEN_ ? 2 : 1;
    d.startingCursorId = next_cursor_id;
    next_cursor_id += d.cursorCount;
    d.synthetic = true;
    copy_wstr(d.product, 64,
              pointerType == PT_PEN_ ? "HID-compliant pen" :
              pointerType == PT_TOUCHPAD_ ? "HID-compliant touch pad" : "HID-compliant touch screen");
    pointer_devices.push_back(d);
    HANDLE h = d.handle;
    pthread_mutex_unlock(&pointer_lock);

    notify_device_change(h, PDC_ARRIVAL_);
    return h;
}
static WINAPI TT_NOSP __attribute__((noinline)) HANDLE create_synthetic_device_common(DWORD pointerType, ULONG maxCount, DWORD feedbackMode,
                                                                                      HMONITOR hMonitor, ULONG devW, ULONG devH, DWORD options, bool v2)
{
    if (pointerType == PT_TOUCH_) {
        if (!maxCount || maxCount > MAX_TOUCH_COUNT_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    } else if (pointerType == PT_PEN_) {
        if (maxCount != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    } else if (v2 && pointerType == PT_TOUCHPAD_) {
        if (!maxCount || maxCount > MAX_TOUCHPAD_COUNT_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (feedbackMode != POINTER_FEEDBACK_NONE_ || hMonitor != nullptr ||
            !(options & SDCO_PHYSICAL_SIZE_) || !devW || !devH) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (feedbackMode != POINTER_FEEDBACK_DEFAULT_ && feedbackMode != POINTER_FEEDBACK_INDIRECT_ &&
        feedbackMode != POINTER_FEEDBACK_NONE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (options & ~(SDCO_PHYSICAL_SIZE_ | SDCO_TOUCHPAD_GESTURE_ONLY_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if ((options & SDCO_TOUCHPAD_GESTURE_ONLY_) && pointerType != PT_TOUCHPAD_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if ((options & SDCO_PHYSICAL_SIZE_) && (!devW || !devH)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (devW > (ULONG)INT32_MAX || devH > (ULONG)INT32_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    return create_synthetic_device_body(pointerType, maxCount, feedbackMode, hMonitor, devW, devH, options);
}

static WINAPI TT_NOSP HANDLE tt_CreateSyntheticPointerDevice(DWORD pointerType, ULONG maxCount, DWORD mode)
{
    return create_synthetic_device_common(pointerType, maxCount, mode, nullptr, 0, 0, 0, false);
}

static WINAPI TT_NOSP HANDLE tt_CreateSyntheticPointerDevice2(const void *pParams)
{
    if (!pParams) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    SYNTHETIC_DEVICE_CREATION_PARAMS_ p = {};
    if (!tt_peek_copy(&p, pParams, sizeof p)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return create_synthetic_device_common(p.pointerType, p.maxCount, p.feedbackMode,
                                          p.hMonitor, p.deviceWidth, p.deviceHeight, p.options, true);
}

static __attribute__((noinline)) BOOL inject_synthetic_pointer_input_body(HANDLE device, const void *pointerInfo, UINT32 count)
{
    pthread_mutex_lock(&pointer_lock);
    PointerDevice *d = find_device_locked(device, true);
    if (!d || count > d->maxContacts) { pthread_mutex_unlock(&pointer_lock); return no_pointer(); }
    PointerDevice snap = *d;
    pthread_mutex_unlock(&pointer_lock);

    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(POINTER_TYPE_INFO_), &bytes) ||
        !tt_mem_readable(pointerInfo, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    std::vector<POINTER_TYPE_INFO_> items;
    if (!tt::try_vec_grow(items, count)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    items.resize(count);
    for (UINT32 i = 0; i < count; i++) {
        if (!tt_peek_copy(&items[i], (const uint8_t *)pointerInfo + i * sizeof(POINTER_TYPE_INFO_), sizeof(POINTER_TYPE_INFO_))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (items[i].type != snap.pointerType) return no_pointer();
        POINTER_INFO_ &pi = items[i].type == PT_PEN_ ? items[i].penInfo.pointerInfo : items[i].touchInfo.pointerInfo;
        if (pi.pointerType && pi.pointerType != snap.pointerType) return no_pointer();
        pi.pointerType = snap.pointerType;
    }
    return inject_frame(snap, items);
}
static WINAPI TT_NOSP BOOL tt_InjectSyntheticPointerInput(HANDLE device, const void *pointerInfo, UINT32 count)
{
    if (!device || !pointerInfo || !count) return no_pointer();
    return inject_synthetic_pointer_input_body(device, pointerInfo, count);
}

static __attribute__((noinline)) void destroy_synthetic_pointer_device_body(HANDLE device)
{
    bool removed = false;
    pthread_mutex_lock(&pointer_lock);
    for (size_t i = 0; i < pointer_devices.size(); i++) {
        if (pointer_devices[i].handle == device && pointer_devices[i].synthetic) {
            pointer_devices[i] = std::move(pointer_devices.back());
            pointer_devices.pop_back();
            removed = true;
            break;
        }
    }
    if (removed) reclaim_device_frames_locked(device);
    pthread_mutex_unlock(&pointer_lock);
    if (removed) notify_device_change(device, PDC_REMOVAL_);
}
static WINAPI TT_NOSP void tt_DestroySyntheticPointerDevice(HANDLE device)
{
    if (!device) return;
    destroy_synthetic_pointer_device_body(device);
}

/* ---- Touch Window & HTOUCHINPUT ---- */
static WINAPI BOOL tt_RegisterTouchWindow(HWND h, ULONG flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (flags & ~3u /* TWF_FINETOUCH | TWF_WANTPALM */) return no_pointer();
    __atomic_store_n(&w->touch, (uint8_t)(TOUCH_REGISTERED | flags), __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_UnregisterTouchWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    __atomic_store_n(&w->touch, (uint8_t)0, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI __attribute__((noinline, cold)) BOOL is_touch_window_xwin(HWND h, ULONG *flags)
{
    if (tt_xwin_owner(h, NULL)) {
        if (flags && !tt_poke(flags, (ULONG)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return FALSE;
}

static WINAPI TT_NOSP BOOL tt_IsTouchWindow(HWND h, ULONG *flags)
{
    if (flags) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(flags, sizeof *flags, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    tt_window *w = tt_window_get(h);
    if (!w) return is_touch_window_xwin(h, flags);
    uint8_t t = __atomic_load_n(&w->touch, __ATOMIC_ACQUIRE);
    if (flags) {
        ULONG f = t & ~TOUCH_REGISTERED;
        if (!tt_poke(flags, f)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return t != 0;
}

static WINAPI BOOL tt_GetTouchInputInfo(HANDLE hTouchInput, UINT cInputs, void *pInputs, int cbSize)
{
    if (cbSize != (int)sizeof(TOUCHINPUT_) || !cInputs || !pInputs) return no_pointer();
    pthread_mutex_lock(&pointer_lock);
    if (auto e = touch_handles.find(hTouchInput); e != touch_handles.end()) {
        const auto inputs = e->second;
        pthread_mutex_unlock(&pointer_lock);
        UINT n = cInputs < (UINT)inputs.size() ? cInputs : (UINT)inputs.size();
        size_t bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof(TOUCHINPUT_), &bytes) ||
                  !tt_mem_writable(pInputs, bytes) ||
                  !tt_poke_copy(pInputs, inputs.data(), bytes))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    pthread_mutex_unlock(&pointer_lock);
    return no_touch_handle();
}

static WINAPI BOOL tt_CloseTouchInputHandle(HANDLE hTouchInput)
{
    if (!hTouchInput) return FALSE;
    pthread_mutex_lock(&pointer_lock);
    bool closed = touch_handles.erase(hTouchInput) != 0;
    pthread_mutex_unlock(&pointer_lock);
    return closed ? TRUE : no_touch_handle();
}

/* ---- Contact feedback and input redirection ---- */
constexpr UINT32 FEEDBACK_LAST_ = 11;   /* FEEDBACK_GESTURE_PRESSANDTAP; the first type is 1 */

/* a per-window BOOL for each FEEDBACK_TYPE; nothing here draws contact feedback, so it is only kept */
static WINAPI TT_NOSP BOOL tt_SetWindowFeedbackSetting(HWND h, UINT32 type, DWORD flags, UINT32 size, const void *config)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (type < 1 || type > FEEDBACK_LAST_ || flags || size != (config ? sizeof(BOOL) : 0)) return no_pointer();
    BOOL on = FALSE;
    if (config && !tt_peek_copy(&on, config, sizeof on)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    const uint32_t set = 1u << type, val = set << 16;
    uint32_t old = __atomic_load_n(&w->feedback, __ATOMIC_ACQUIRE), now;
    do now = (old & ~(set | val)) | (config ? set : 0) | (on ? val : 0);
    while (!__atomic_compare_exchange_n(&w->feedback, &old, now, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return TRUE;
}

static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL get_feedback_xwin_body(HWND h, UINT32 type, DWORD flags, UINT32 *size, void *config)
{
    if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (type < 1 || type > FEEDBACK_LAST_ || (flags & ~1u /* GWFS_INCLUDE_ANCESTORS */) || !size) return no_pointer();
    UINT32 sz = 0;
    if (!tt_peek_copy(&sz, size, sizeof sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (sz != sizeof(BOOL)) return no_pointer();
    if (config && !tt_mem_writable(config, sizeof(BOOL))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return FALSE;
}

static WINAPI __attribute__((noinline, cold)) BOOL get_feedback_ancestor_body(tt_window *w, UINT32 type, void *config)
{
    tt_window *seen_sbo[64];
    size_t seen_n = 0;
    std::vector<tt_window *> seen_ov;
    auto visit = [&](tt_window *x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        for (tt_window *s : seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
        seen_ov.push_back(x);
        return true;
    };
    if (w) (void)visit(w);
    while (w) {
        w = tt_is_child(w) ? tt_window_get(w->parent) : nullptr;
        if (!w || !visit(w)) break;
        uint32_t f = __atomic_load_n(&w->feedback, __ATOMIC_ACQUIRE);
        if (f & (1u << type)) {
            BOOL on = (f >> (16 + type)) & 1;
            if (config && !tt_poke((BOOL *)config, on)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI TT_NOSP BOOL tt_GetWindowFeedbackSetting(HWND h, UINT32 type, DWORD flags, UINT32 *size, void *config)
{
    tt_window *w = tt_window_get(h);
    if (!w) return get_feedback_xwin_body(h, type, flags, size, config);
    if (type < 1 || type > FEEDBACK_LAST_ || (flags & ~1u /* GWFS_INCLUDE_ANCESTORS */) || !size) return no_pointer();
    UINT32 sz = 0;
    if (!tt_peek_copy(&sz, size, sizeof sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (sz != sizeof(BOOL)) return no_pointer();
    if (config) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(config, sizeof(BOOL), &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    uint32_t f = __atomic_load_n(&w->feedback, __ATOMIC_ACQUIRE);
    if (f & (1u << type)) {
        BOOL on = (f >> (16 + type)) & 1;
        if (config && !tt_poke((BOOL *)config, on)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (flags & 1) return get_feedback_ancestor_body(w, type, config);
    return FALSE;   /* not configured */
}

/* Redirecting all touch, pen or touchpad input of the desktop to one window is for UI Access processes (assistive
 * technology); no token here has it (TokenUIAccess), so after the argument checks both directions are denied. */
static WINAPI BOOL tt_RegisterPointerInputTarget(HWND h, DWORD type)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (type != PT_TOUCH_ && type != PT_PEN_ && type != PT_TOUCHPAD_) return no_pointer();
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOL tt_UnregisterPointerInputTarget(HWND h, DWORD type) { return tt_RegisterPointerInputTarget(h, type); }
static WINAPI BOOL tt_RegisterPointerInputTargetEx(HWND h, DWORD type, BOOL observe) { (void)observe; return tt_RegisterPointerInputTarget(h, type); }

/* ---- Gestures ---- */
static __attribute__((noinline)) BOOL get_gesture_info_body(HANDLE hGestureInfo, void *pGestureInfo)
{
    UINT cb = 0;
    if (!tt_mem_writable(pGestureInfo, sizeof(GESTUREINFO_)) || !tt_peek_copy(&cb, pGestureInfo, sizeof cb))
        return no_pointer();
    if (cb != sizeof(GESTUREINFO_))
        return no_pointer();
    if (!hGestureInfo)
        return no_touch_handle();
    GESTUREINFO_ snap = {};
    bool found = false;
    pthread_mutex_lock(&gesture_lock);
    for (const auto &e : gesture_handles) {
        if (e.handle == hGestureInfo) {
            snap = e.info;
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&gesture_lock);
    if (!found) return no_touch_handle();
    if (!tt_poke_copy(pGestureInfo, &snap, sizeof(GESTUREINFO_))) return no_pointer();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetGestureInfo(HANDLE hGestureInfo, void *pGestureInfo)
{
    if (!pGestureInfo) return no_pointer();
    return get_gesture_info_body(hGestureInfo, pGestureInfo);
}

static WINAPI __attribute__((noinline)) BOOL get_gesture_extra_args_body(HANDLE hGestureInfo, UINT cbExtraArgs, BYTE *pExtraArgs)
{
    if (!tt_mem_writable(pExtraArgs, cbExtraArgs))
        return no_pointer();
    if (!hGestureInfo)
        return no_touch_handle();
    std::vector<BYTE> extra;
    bool found = false;
    pthread_mutex_lock(&gesture_lock);
    for (const auto &e : gesture_handles) {
        if (e.handle == hGestureInfo) {
            if (cbExtraArgs < e.extra.size()) {
                pthread_mutex_unlock(&gesture_lock);
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
                return FALSE;
            }
            extra = e.extra;
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&gesture_lock);
    if (!found) return no_touch_handle();
    if (!extra.empty() && !tt_poke_copy(pExtraArgs, extra.data(), extra.size()))
        return no_pointer();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetGestureExtraArgs(HANDLE hGestureInfo, UINT cbExtraArgs, BYTE *pExtraArgs)
{
    if (!pExtraArgs || cbExtraArgs == 0) return no_pointer();
    return get_gesture_extra_args_body(hGestureInfo, cbExtraArgs, pExtraArgs);
}

static __attribute__((noinline)) BOOL close_gesture_info_handle_body(HANDLE hGestureInfo)
{
    pthread_mutex_lock(&gesture_lock);
    for (size_t i = 0; i < gesture_handles.size(); i++) {
        if (gesture_handles[i].handle == hGestureInfo) {
            gesture_handles[i] = std::move(gesture_handles.back());
            gesture_handles.pop_back();
            pthread_mutex_unlock(&gesture_lock);
            return TRUE;
        }
    }
    pthread_mutex_unlock(&gesture_lock);
    return no_touch_handle();
}
static WINAPI TT_NOSP BOOL tt_CloseGestureInfoHandle(HANDLE hGestureInfo)
{
    if (!hGestureInfo) return FALSE;
    return close_gesture_info_handle_body(hGestureInfo);
}

static WINAPI __attribute__((noinline)) BOOL set_gesture_config_body(HWND h, UINT count, const void *cfg)
{
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(GestureConfig_), &bytes)) return no_pointer();
    if (!tt_mem_readable(cfg, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::unique_ptr<GestureConfig_[]> incoming(new (std::nothrow) GestureConfig_[count]);
    if (!incoming) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(incoming.get(), cfg, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    bool has_zero = false, has_specific = false;
    for (UINT i = 0; i < count; i++) {
        if (incoming[i].dwWant & incoming[i].dwBlock) return no_pointer();
        if (incoming[i].dwID == 0) has_zero = true;
        else has_specific = true;
    }
    if (has_zero && has_specific) return no_pointer();
    /* Deduplicate incoming entries off-lock in O(count log count), last duplicate dwID wins. */
    struct GIdx { DWORD id; UINT pos; };
    std::unique_ptr<GIdx[]> order(new (std::nothrow) GIdx[count]);
    if (!order) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (UINT i = 0; i < count; i++) order[i] = { incoming[i].dwID, i };
    std::sort(order.get(), order.get() + count, [](const GIdx &a, const GIdx &b) {
        return a.id != b.id ? a.id < b.id : a.pos < b.pos;
    });
    std::unique_ptr<GestureConfig_[]> dedup(new (std::nothrow) GestureConfig_[count]);
    if (!dedup) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t ucount = 0;
    for (UINT i = 0; i < count; i++) {
        if (i + 1 < count && order[i + 1].id == order[i].id) continue;
        dedup[ucount++] = incoming[order[i].pos];
    }

    pthread_mutex_lock(&gesture_lock);
    WndGesture *wg = nullptr;
    for (auto &e : gesture_cfgs) if (e.hwnd == h) { wg = &e; break; }
    const size_t old_n = wg ? wg->items.size() : 0;
    /* Two-pointer count of merged unique sorted items */
    size_t i = 0, j = 0, merged_n = 0;
    while (i < old_n && j < ucount) {
        DWORD oid = wg->items[i].dwID, nid = dedup[j].dwID;
        if (oid < nid) { i++; }
        else if (nid < oid) { j++; }
        else { i++; j++; }
        merged_n++;
    }
    merged_n += (old_n - i) + (ucount - j);
    std::vector<GestureConfig_> merged;
    if (!tt::try_vec_grow(merged, merged_n) ||
        (!wg && !tt::try_vec_grow(gesture_cfgs, gesture_cfgs.size() + 1u))) {
        pthread_mutex_unlock(&gesture_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    i = 0; j = 0;
    while (i < old_n && j < ucount) {
        DWORD oid = wg->items[i].dwID, nid = dedup[j].dwID;
        if (oid < nid) merged.push_back(wg->items[i++]);
        else if (nid < oid) merged.push_back(dedup[j++]);
        else { merged.push_back(dedup[j++]); i++; }
    }
    while (i < old_n) merged.push_back(wg->items[i++]);
    while (j < ucount) merged.push_back(dedup[j++]);
    if (!wg) { gesture_cfgs.push_back({ h, std::move(merged) }); }
    else wg->items.swap(merged);
    __atomic_store_n(&g_gesture_cfgs_live, gesture_cfgs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&gesture_lock);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetGestureConfig(HWND h, DWORD reserved, UINT count, const void *cfg, UINT cb)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (reserved || cb != sizeof(GestureConfig_) || !count || !cfg) return no_pointer();
    return set_gesture_config_body(h, count, cfg);
}

static __attribute__((noinline)) BOOL get_gesture_config_body(HWND h, DWORD reserved, DWORD flags, UINT *pcount, void *cfg, UINT cb)
{
    if (!tt_window_get(h) && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (reserved || (flags & ~1u /* GCF_INCLUDE_ANCESTORS */) || cb != sizeof(GestureConfig_) || !pcount)
        return no_pointer();
    UINT count = 0;
    if (!tt_peek_copy(&count, pcount, sizeof count)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    size_t bytes = 0;
    if ((count && !cfg) || !tt::checked_mul((size_t)count, sizeof(GestureConfig_), &bytes)) return no_pointer();
    if (count && (!tt_mem_readable(cfg, bytes) || !tt_mem_writable(cfg, bytes))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    std::unique_ptr<GestureConfig_[]> list(count ? new (std::nothrow) GestureConfig_[count] : nullptr);
    if (count && !list) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (count && !tt_peek_copy(list.get(), cfg, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    HWND seen_sbo[64];
    std::vector<HWND> seen_ov;
    pthread_mutex_lock(&gesture_lock);
    for (UINT i = 0; i < count; i++) {
        GestureConfig_ &g = list[i];
        g.dwWant = 0; g.dwBlock = 0;
        size_t seen_n = 0;
        seen_ov.clear();
        auto visit = [&](HWND x) -> bool {
            for (size_t j = 0; j < seen_n; j++) if (seen_sbo[j] == x) return false;
            for (HWND s : seen_ov) if (s == x) return false;
            if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
            if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
            seen_ov.push_back(x);
            return true;
        };
        HWND cur = h;
        while (cur && visit(cur)) {
            bool found = false;
            for (const auto &e : gesture_cfgs) {
                if (e.hwnd == cur) {
                    for (const auto &it : e.items)
                        if (it.dwID == g.dwID) { g.dwWant = it.dwWant; g.dwBlock = it.dwBlock; found = true; break; }
                    break;
                }
            }
            if (found || !(flags & 1u)) break;
            tt_window *w = tt_window_get(cur);
            cur = w ? w->parent : nullptr;
        }
    }
    pthread_mutex_unlock(&gesture_lock);
    if (count && !tt_poke_copy(cfg, list.get(), bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetGestureConfig(HWND h, DWORD reserved, DWORD flags, UINT *pcount, void *cfg, UINT cb)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return get_gesture_config_body(h, reserved, flags, pcount, cfg, cb);
}

/* ---- WindowFromPhysicalPoint (POINT by value: 8 bytes on both x64 and i386) ---- */
static WINAPI HWND tt_WindowFromPhysicalPoint(POINT pt)
{
    POINT logical = pt;
    if (!proc_dpi_aware()) {
        int n = tt_wl_monitor_count();
        tt_monitor *p0 = tt_wl_monitor(0);
        if (p0) {
            for (int i = 0; i < n; i++) {
                tt_monitor *m = tt_wl_monitor(i);
                if (!m || m->scale <= 0.0) continue;
                RECT pr = monitor_phys_rect(i);
                if (pt.x >= pr.left && pt.x < pr.right && pt.y >= pr.top && pt.y < pr.bottom) {
                    long lx = m->x - p0->x, ly = m->y - p0->y;
                    logical.x = (LONG)(lx + lround((pt.x - pr.left) / m->scale));
                    logical.y = (LONG)(ly + lround((pt.y - pr.top) / m->scale));
                    break;
                }
            }
        }
    }
    return window_from_point(logical);
}

TT_EXPORTS("user32", user32_pointer,
    TT_X(SetWindowFeedbackSetting), TT_X(GetWindowFeedbackSetting), TT_X(RegisterPointerInputTarget), TT_X(RegisterPointerInputTargetEx),
    TT_X(UnregisterPointerInputTarget), { "UnregisterPointerInputTargetEx", (void *)tt_UnregisterPointerInputTarget },
    TT_X(EnableMouseInPointer), TT_X(IsMouseInPointerEnabled),
    TT_X(InitializeTouchInjection), TT_X(InjectTouchInput),
    TT_X(CreateSyntheticPointerDevice), TT_X(CreateSyntheticPointerDevice2),
    TT_X(InjectSyntheticPointerInput), TT_X(DestroySyntheticPointerDevice),
    TT_X(GetPointerDevices), TT_X(GetPointerDevice), TT_X(GetPointerDeviceProperties),
    TT_X(GetPointerDeviceRects), TT_X(GetPointerDeviceCursors),
    TT_X(GetPointerDeviceInputSpace), TT_X(GetPointerDeviceOrientation),
    TT_X(RegisterPointerDeviceNotifications),
    TT_X(RegisterPrecisionTouchpadThread), TT_X(RegisterPrecisionTouchpadWindow),
    TT_X(MITSynthesizeTouchInput), TT_X(RIMEnableMonitorMappingForDevice),
    TT_X(GetPointerType), TT_X(GetPointerInfo), TT_X(GetPointerTouchInfo), TT_X(GetPointerPenInfo), TT_X(GetPointerTouchpadInfo),
    TT_X(GetPointerInfoHistory), TT_X(GetPointerTouchInfoHistory), TT_X(GetPointerPenInfoHistory), TT_X(GetPointerTouchpadInfoHistory),
    TT_X(GetPointerFrameInfo), TT_X(GetPointerFrameTouchInfo), TT_X(GetPointerFramePenInfo), TT_X(GetPointerFrameTouchpadInfo),
    TT_X(GetPointerFrameInfoHistory), TT_X(GetPointerFrameTouchInfoHistory), TT_X(GetPointerFramePenInfoHistory), TT_X(GetPointerFrameTouchpadInfoHistory),
    TT_X(GetPointerFrameArrivalTimes), TT_X(GetPointerFrameTimes),
    TT_X(GetPointerCursorId), TT_X(GetPointerInputTransform), TT_X(GetRawPointerDeviceData),
    TT_X(SkipPointerFrameMessages),
    TT_X(RegisterTouchWindow), TT_X(UnregisterTouchWindow), TT_X(IsTouchWindow),
    TT_X(GetTouchInputInfo), TT_X(CloseTouchInputHandle),
    TT_X(GetGestureInfo), TT_X(GetGestureExtraArgs), TT_X(CloseGestureInfoHandle),
    TT_X(SetGestureConfig), TT_X(GetGestureConfig),
    TT_X(WindowFromPhysicalPoint))
