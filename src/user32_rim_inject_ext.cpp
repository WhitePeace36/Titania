/*
 * user32_rim_inject_ext.cpp: Wave U32-2 (Topic 559) — user32.dll Raw Input Manager
 * (23 RIM* exports), Synthetic Input Injection (11 exports), and Delegated Input /
 * Handwriting / Pointer Inertia / InputSpace / MIT / Cursor / DManip (18 exports)
 * = 52 exports total.
 */
#include "user32_internal.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <deque>
#include <limits.h>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "util/win_id.h"

extern uint64_t tt_cursoricon_gen(HCURSOR c); /* src/cursoricon.cpp */

uint32_t tt_user32_system_cursor_hidden = 0;

namespace {

/* ---- Win32 / NTSTATUS constants ---- */
constexpr DWORD U32_ERR_INVALID_HANDLE        = 6u;
constexpr DWORD U32_ERR_NOT_ENOUGH_MEMORY     = 8u;
constexpr DWORD U32_ERR_INVALID_PARAMETER     = 87u;
constexpr DWORD U32_ERR_INSUFFICIENT_BUFFER   = 122u;
constexpr DWORD U32_ERR_NOACCESS              = 998u;
constexpr DWORD U32_ERR_NOT_FOUND             = 1168u;
constexpr DWORD U32_ERR_INVALID_WINDOW_HANDLE = 1400u;
constexpr DWORD U32_ERR_INVALID_CURSOR_HANDLE = 1402u;

constexpr NTSTATUS RIM_STATUS_SUCCESS                = 0x00000000;
constexpr NTSTATUS RIM_STATUS_PENDING                = 0x00000103;
constexpr NTSTATUS RIM_STATUS_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS RIM_STATUS_INVALID_HANDLE         = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS RIM_STATUS_INVALID_PARAMETER      = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS RIM_STATUS_BUFFER_TOO_SMALL       = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS RIM_STATUS_INSUFFICIENT_RESOURCES = (NTSTATUS)0xC000009Au;
constexpr NTSTATUS RIM_STATUS_NOT_SUPPORTED          = (NTSTATUS)0xC00000BBu;

/* Unique TT_OBJ_CUSTOM kind tags (verified disjoint across src/) */
constexpr int TT_RIM_REG_KIND_ = 0x52494D52; /* 'RIMR' */
constexpr int TT_RIM_OBS_KIND_ = 0x52494D4F; /* 'RIMO' */
constexpr int TT_INJ_DEV_KIND_ = 0x494E4A44; /* 'INJD' */

/* Raw input built-in device handles (matching src/user32_rawinput.cpp) */
constexpr uintptr_t RIM_DEV_MOUSE_    = 1u;
constexpr uintptr_t RIM_DEV_KEYBOARD_ = 2u;
constexpr uintptr_t RIM_JOY_BASE_     = 0x100u;

/* RIM input type mask bits */
constexpr DWORD RIM_INPUT_MOUSE_    = 0x0001u;
constexpr DWORD RIM_INPUT_KEYBOARD_ = 0x0002u;
constexpr DWORD RIM_INPUT_HID_      = 0x0004u;
constexpr DWORD RIM_INPUT_TOUCH_    = 0x0008u;
constexpr DWORD RIM_INPUT_PEN_      = 0x0010u;
constexpr DWORD RIM_INPUT_TOUCHPAD_ = 0x0020u;
constexpr DWORD RIM_INPUT_MASK_ALL_ = 0x0000FFFFu;

/* Pointer types & feedback modes (matching src/user32_pointer.cpp) */
constexpr DWORD PT_TOUCH_    = 2u;
constexpr DWORD PT_PEN_      = 3u;
constexpr DWORD PT_TOUCHPAD_ = 5u;
constexpr DWORD POINTER_FEEDBACK_DEFAULT_  = 1u;
constexpr DWORD POINTER_FEEDBACK_INDIRECT_ = 2u;
constexpr DWORD POINTER_FEEDBACK_NONE_     = 3u;

/* Standard HID IOCTLs */
constexpr DWORD IOCTL_HID_GET_COLLECTION_INFORMATION_ = 0x000B01AAu;
constexpr DWORD IOCTL_HID_SET_FEATURE_                = 0x000B0191u;
constexpr DWORD IOCTL_HID_GET_FEATURE_                = 0x000B0192u;
constexpr DWORD IOCTL_HID_SET_OUTPUT_REPORT_          = 0x000B0195u;
constexpr DWORD IOCTL_HID_GET_INPUT_REPORT_           = 0x000B01A2u;

/* Fallible guest-copy helper backed by tt::TryBuf (can_alloc_hw + overflow-safe growth). */
static bool rim_peek_buf(tt::TryBuf &dst, const void *src, size_t len)
{
    if (!len) { dst.reset(); return true; }
    tt::TryBuf b;
    if (!b.resize(len) || !tt_peek_copy(b.bytes(), src, len)) return false;
    dst = std::move(b);
    return true;
}

/* ---- Exact ABI structs ---- */
struct UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};
static_assert(sizeof(UNICODE_STRING_) == (TT_64 ? 16 : 8), "UNICODE_STRING size");

struct RIM_IO_STATUS_BLOCK_ {
    union {
        NTSTATUS Status;
        void *Pointer;
    };
    ULONG_PTR Information;
};
static_assert(sizeof(RIM_IO_STATUS_BLOCK_) == (TT_64 ? 16 : 8), "IO_STATUS_BLOCK size");

struct HID_COLLECTION_INFORMATION_ {
    ULONG DescriptorSize;
    BOOLEAN Polled;
    BYTE Reserved1[1];
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
};
static_assert(sizeof(HID_COLLECTION_INFORMATION_) == 12, "HID_COLLECTION_INFORMATION size");

struct RIM_DEVICE_PROPERTIES_ {
    DWORD dwDeviceType;     /* 0=mouse, 1=keyboard, 2=hid/pointer */
    DWORD dwFlags;
    USHORT usUsagePage;
    USHORT usUsage;
    USHORT wVendorId;
    USHORT wProductId;
    USHORT wVersionNumber;
    USHORT wReserved;
    RECT rcPhysical;
};
static_assert(sizeof(RIM_DEVICE_PROPERTIES_) == 36, "RIM_DEVICE_PROPERTIES size");

struct INJ_GENERIC_HID_INFO_ {
    USHORT usUsagePage;
    USHORT usUsage;
    USHORT wVendorId;
    USHORT wProductId;
    USHORT wVersionNumber;
    USHORT wFlags;
    DWORD cbReportDescriptor;
};
static_assert(sizeof(INJ_GENERIC_HID_INFO_) == 16, "INJ_GENERIC_HID_INFO size");

struct KEYBDINPUT_U32_ {
    WORD wVk;
    WORD wScan;
    DWORD dwFlags;
    DWORD time;
    ULONG_PTR dwExtraInfo;
};
struct MOUSEINPUT_U32_ {
    LONG dx;
    LONG dy;
    DWORD mouseData;
    DWORD dwFlags;
    DWORD time;
    ULONG_PTR dwExtraInfo;
};
struct INPUT_U32_ {
    DWORD type;
    union {
        MOUSEINPUT_U32_ mi;
        KEYBDINPUT_U32_ ki;
        struct { DWORD uMsg; WORD l; WORD h; } hi;
    };
};
static_assert(sizeof(INPUT_U32_) == (TT_64 ? 40 : 28), "INPUT ABI size");

struct POINTER_TYPE_INFO_MIN_ {
    BYTE raw[TT_64 ? 152 : 144];
};
static_assert(sizeof(POINTER_TYPE_INFO_MIN_) == (TT_64 ? 152 : 144), "POINTER_TYPE_INFO size");

struct EXT_PTR_PROP_ {
    DWORD dwPropertyId;
    DWORD dwValue;
};
static_assert(sizeof(EXT_PTR_PROP_) == 8, "EXT_PTR_PROP size");

struct WINDOW_INPUT_SINK_HINTS_ {
    DWORD dwFlags;
    DWORD dwReserved;
};
static_assert(sizeof(WINDOW_INPUT_SINK_HINTS_) == 8, "WINDOW_INPUT_SINK_HINTS size");

/* ---- Managed kernel-style objects ---- */
struct RimPacket {
    HANDLE source_device;
    DWORD input_type;
    tt::TryBuf data;
};

struct PinnedEvent {
    HANDLE h = nullptr;
    tt_object *obj = nullptr;
};

struct RimRegObj {
    DWORD input_type = 0;
    DWORD usage_page = 0;
    DWORD usage = 0;
    DWORD flags = 0;
    DWORD ex_flags = 0;
    DWORD source_pid = 0;
    PinnedEvent pnp_ev;
    void *pnp_callback = nullptr;
    void *context = nullptr;
    std::u16string device_filter;
    uint32_t pnp_seq = 0;
    uint32_t async_pnp_seq = 0;
    uint32_t timer_seq = 0;
    std::deque<RimPacket> queue;
    std::unordered_set<void *> tracked_buffers;
};

struct RimObserverObj {
    void *guest_buf = nullptr;
    DWORD guest_buf_size = 0;
    PinnedEvent ready_ev;
    DWORD input_type = 0;
    DWORD usage_page = 0;
    DWORD usage = 0;
    DWORD flags = 0;
    uint64_t armed_gen = 0;
    bool armed = false;
    std::deque<RimPacket> pending;
};

enum InjDevClass : uint32_t {
    INJ_CLASS_GENERIC_HID = 1,
    INJ_CLASS_INPUT_DEV   = 2,
    INJ_CLASS_POINTER     = 3,
};

struct InjDeviceObj {
    InjDevClass cls = INJ_CLASS_GENERIC_HID;
    HANDLE self_handle = nullptr;
    HANDLE synth_pointer_handle = nullptr;
    DWORD pointer_type = 0;
    ULONG max_contacts = 0;
    DWORD feedback_mode = POINTER_FEEDBACK_DEFAULT_;
    HMONITOR monitor = nullptr;
    DWORD flags = 0;
    USHORT usage_page = 1;
    USHORT usage = 0;
    USHORT vendor_id = 0x045Eu;
    USHORT product_id = 0x0900u;
    USHORT version = 0x0100u;
    DWORD source_pid = 0;
    RECT physical_rect = { 0, 0, 1920, 1080 };
    tt::TryBuf descriptor;
    tt::TryBuf last_input_report;
    tt::TryBuf last_output_report;
    std::unordered_map<BYTE, tt::TryBuf> feature_reports;
    uint64_t injected_count = 0;
};

struct ExtPropKey {
    uintptr_t dev;
    DWORD prop_id;
    bool operator==(const ExtPropKey &o) const { return dev == o.dev && prop_id == o.prop_id; }
};
struct ExtPropKeyHash {
    size_t operator()(const ExtPropKey &k) const {
        return std::hash<uintptr_t>{}(k.dev) ^ ((size_t)k.prop_id * 0x9e3779b9u);
    }
};

struct InertiaState {
    UINT32 pointer_id = 0;
    DWORD flags = 0;
    uint64_t timestamp_100ns = 0;
    tt::TryBuf payload;
};

struct HandwritingDelegation {
    DWORD target_tid = 0;
    DWORD flags = 0;
    uint32_t handled_count = 0;
};

struct InputSpaceBinding {
    DWORD space_id = 0;
    DWORD flags = 0;
};

/* ---- Global synchronized state (never hold across probes, heap allocs, Win32 calls, or tt_object_release) ---- */
pthread_mutex_t g_rim_lock = PTHREAD_MUTEX_INITIALIZER;

std::unordered_set<RimRegObj *> g_rim_regs;
std::unordered_set<RimObserverObj *> g_rim_observers;
std::unordered_map<ExtPropKey, tt::TryBuf, ExtPropKeyHash> g_ext_dev_props;
std::unordered_map<uintptr_t, InputSpaceBinding> g_dev_input_spaces;
std::unordered_map<uintptr_t, InertiaState> g_dev_inertia;
std::unordered_map<uintptr_t, HCURSOR> g_cursor_contents;
std::unordered_map<uint64_t, bool> g_thread_input_blocked;

/* Per-window state strictly keyed by live tt_window * with dead-window pruning */
std::unordered_map<tt_window *, DWORD> g_delegated_windows;
std::unordered_map<tt_window *, InertiaState> g_window_inertia;
std::unordered_map<tt_window *, HandwritingDelegation> g_handwriting_delegations;
std::unordered_map<tt_window *, WINDOW_INPUT_SINK_HINTS_> g_window_input_sink_hints;
tt_window *g_mit_last_recipient = nullptr;

HANDLE g_mit_cursor_event = nullptr;
tt_object *g_mit_cursor_obj = nullptr;
uint32_t g_rim_test_mode = 0;
uint32_t g_dmanip_initialized = 0;
uint32_t g_dmanip_registered = 0;
uint32_t g_next_inj_pid_seq = 1;

/* ---- Helpers ---- */
template <class F>
static inline F cached_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}


static inline DWORD current_pid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = cached_fn<fn_t>(&slot, "kernel32", "GetCurrentProcessId");
    return fn ? fn() : 0u;
}

static inline DWORD current_tid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = cached_fn<fn_t>(&slot, "kernel32", "GetCurrentThreadId");
    return fn ? fn() : 0u;
}

static inline PinnedEvent pin_event_handle(HANDLE h)
{
    if (!h) return {};
    tt_object *obj = tt_handle_get(h, TT_OBJ_EVENT);
    if (!obj) return {};
    return { h, obj };
}

static inline PinnedEvent clone_pinned_event_locked(const PinnedEvent &pe)
{
    if (!pe.h || !pe.obj) return {};
    __atomic_add_fetch(&pe.obj->refs, 1, __ATOMIC_RELAXED);
    return pe;
}

static inline void release_pinned_event(PinnedEvent &pe)
{
    if (pe.obj) tt_object_release(pe.obj);
    pe.h = nullptr;
    pe.obj = nullptr;
}

static inline void signal_pinned_event(const PinnedEvent &pe)
{
    if (!pe.h || !pe.obj) return;
    tt_object *live = tt_handle_get(pe.h, TT_OBJ_EVENT);
    if (live == pe.obj) {
        DWORD saved_err = tt_get_last_error();
        typedef BOOL (WINAPI *se_t)(HANDLE);
        static void *slot = nullptr;
        auto fn = cached_fn<se_t>(&slot, "kernel32", "SetEvent");
        if (fn) fn(pe.h);
        tt_set_last_error(saved_err);
    }
    if (live) tt_object_release(live);
}

static inline void reset_pinned_event(const PinnedEvent &pe)
{
    if (!pe.h || !pe.obj) return;
    tt_object *live = tt_handle_get(pe.h, TT_OBJ_EVENT);
    if (live == pe.obj) {
        DWORD saved_err = tt_get_last_error();
        typedef BOOL (WINAPI *re_t)(HANDLE);
        static void *slot = nullptr;
        auto fn = cached_fn<re_t>(&slot, "kernel32", "ResetEvent");
        if (fn) fn(pe.h);
        tt_set_last_error(saved_err);
    }
    if (live) tt_object_release(live);
}

static inline bool window_dead(const tt_window *w)
{
    return !w || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
}

static void prune_dead_windows_locked(void)
{
    if (g_mit_last_recipient && window_dead(g_mit_last_recipient))
        g_mit_last_recipient = nullptr;
    /* amortized (each insert calls this): a sweep costs the maps' size, so it runs once per that many calls */
    static size_t prune_calls, prune_every = 64;
    if (++prune_calls < prune_every) return;
    prune_calls = 0;
    size_t left = 0;
    auto prune_map = [&left](auto &m) {
        for (auto it = m.begin(); it != m.end(); ) {
            if (window_dead(it->first)) it = m.erase(it);
            else ++it;
        }
        left += m.size();
    };
    prune_map(g_delegated_windows);
    prune_map(g_window_inertia);
    prune_map(g_handwriting_delegations);
    prune_map(g_window_input_sink_hints);
    prune_every = left > 64 ? left : 64;
}

static uint64_t find_live_thread_serial(DWORD tid)
{
    if (tid == 0) return tt_ensure_thread()->serial;
    uint64_t ser = 0;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->tid == tt_linux_id(tid) && !t->finished) {
            ser = t->serial;
            break;
        }
    }
    return ser;
}

static bool is_valid_cursor_handle(HCURSOR h)
{
    if (!h) return false;
    uintptr_t v = (uintptr_t)h;
    if (v >= 32512u && v < 32700u) return true;
    return tt_cursoricon_gen(h) != 0;
}

/* Destructors for TT_OBJ_CUSTOM handles (always invoked outside g_rim_lock) */
static void destroy_rim_reg(void *p)
{
    auto *obj = static_cast<RimRegObj *>(p);
    if (!obj) return;
    PinnedEvent ev;
    pthread_mutex_lock(&g_rim_lock);
    g_rim_regs.erase(obj);
    ev = obj->pnp_ev;
    obj->pnp_ev = {};
    pthread_mutex_unlock(&g_rim_lock);
    release_pinned_event(ev);
    delete obj;
}

static void destroy_rim_observer(void *p)
{
    auto *obj = static_cast<RimObserverObj *>(p);
    if (!obj) return;
    PinnedEvent ev;
    pthread_mutex_lock(&g_rim_lock);
    g_rim_observers.erase(obj);
    ev = obj->ready_ev;
    obj->ready_ev = {};
    pthread_mutex_unlock(&g_rim_lock);
    release_pinned_event(ev);
    delete obj;
}

static void destroy_inj_device(void *p)
{
    auto *obj = static_cast<InjDeviceObj *>(p);
    if (!obj) return;
    HANDLE synth = nullptr;
    pthread_mutex_lock(&g_rim_lock);
    HANDLE self_h = obj->self_handle;
    if (self_h) {
        g_dev_input_spaces.erase((uintptr_t)self_h);
        g_dev_inertia.erase((uintptr_t)self_h);
        for (auto it = g_ext_dev_props.begin(); it != g_ext_dev_props.end(); ) {
            if (it->first.dev == (uintptr_t)self_h) it = g_ext_dev_props.erase(it);
            else ++it;
        }
    }
    synth = obj->synth_pointer_handle;
    obj->synth_pointer_handle = nullptr;
    pthread_mutex_unlock(&g_rim_lock);
    if (synth) {
        typedef void (WINAPI *dspd_t)(HANDLE);
        static void *slot = nullptr;
        auto fn = cached_fn<dspd_t>(&slot, "user32", "DestroySyntheticPointerDevice");
        if (fn) fn(synth);
    }
    delete obj;
}

/* Safe handle ref helpers (caller must release tt_object* OUTSIDE g_rim_lock!) */
static tt_object *get_custom_obj(HANDLE h, int kind)
{
    if (!h) return nullptr;
    tt_object *o = tt_handle_get(h, TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    if (o->u.custom.kind != kind || !o->u.custom.data) {
        tt_object_release(o);
        return nullptr;
    }
    return o;
}

struct ResolvedDevInfo {
    bool valid = false;
    bool is_injected = false;
    bool oom = false;
    DWORD dev_type = 0; /* 0=mouse, 1=keyboard, 2=hid/pointer */
    USHORT usage_page = 1;
    USHORT usage = 0;
    USHORT vid = 0;
    USHORT pid = 0;
    USHORT version = 0;
    DWORD flags = 0;
    DWORD source_pid = 0;
    RECT physical_rect = { 0, 0, 1920, 1080 };
    std::string path_ascii;
    size_t preparsed_size = 0;
    tt::TryBuf preparsed;
};

static bool fill_default_preparsed(tt::TryBuf &dst, USHORT usage_page, USHORT usage, USHORT vid, USHORT pid)
{
    /* Minimal self-consistent HID preparsed-like descriptor blob */
    BYTE out[32] = {};
    const char sig[8] = { 'H', 'i', 'd', 'P', ' ', 'K', 'D', 'R' };
    memcpy(out, sig, 8);
    memcpy(out + 8, &usage_page, 2);
    memcpy(out + 10, &usage, 2);
    memcpy(out + 12, &vid, 2);
    memcpy(out + 14, &pid, 2);
    WORD input_len = 8, output_len = 8, feat_len = 8;
    memcpy(out + 16, &input_len, 2);
    memcpy(out + 18, &output_len, 2);
    memcpy(out + 20, &feat_len, 2);
    return dst.assign(out, sizeof out);
}

/* Resolve any valid raw/joystick/injected/synthetic-pointer device handle without holding g_rim_lock on entry */
static ResolvedDevInfo resolve_device_info(HANDLE hDevice, bool need_preparsed = false)
{
    ResolvedDevInfo info;
    if (!hDevice) return info;
    uintptr_t v = (uintptr_t)hDevice;

    if (v == RIM_DEV_MOUSE_) {
        info.valid = true;
        info.dev_type = 0;
        info.usage_page = 1;
        info.usage = 2;
        info.vid = 0x0000;
        info.pid = 0x0001;
        info.version = 0x0100;
        info.source_pid = current_pid();
        info.physical_rect = tt_user32::monitor_rect(0);
        info.path_ascii = "\\\\?\\HID#VID_0000&PID_0001#7&1b3c5d7f&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}";
        info.preparsed_size = 32;
        if (need_preparsed && !fill_default_preparsed(info.preparsed, 1, 2, 0, 1)) info.oom = true;
        return info;
    }
    if (v == RIM_DEV_KEYBOARD_) {
        info.valid = true;
        info.dev_type = 1;
        info.usage_page = 1;
        info.usage = 6;
        info.vid = 0x0000;
        info.pid = 0x0002;
        info.version = 0x0100;
        info.source_pid = current_pid();
        info.physical_rect = tt_user32::monitor_rect(0);
        info.path_ascii = "\\\\?\\HID#VID_0000&PID_0002#7&2a4c6e80&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}";
        info.preparsed_size = 32;
        if (need_preparsed && !fill_default_preparsed(info.preparsed, 1, 6, 0, 2)) info.oom = true;
        return info;
    }

    /* Check managed injection device handle */
    tt_object *inj_o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (inj_o) {
        auto *d = static_cast<InjDeviceObj *>(inj_o->u.custom.data);
        pthread_mutex_lock(&g_rim_lock);
        info.valid = true;
        info.is_injected = true;
        info.dev_type = 2;
        info.usage_page = d->usage_page;
        info.usage = d->usage;
        info.vid = d->vendor_id;
        info.pid = d->product_id;
        info.version = d->version;
        info.flags = d->flags;
        info.source_pid = d->source_pid;
        info.physical_rect = d->physical_rect;
        info.preparsed_size = !d->descriptor.empty() ? d->descriptor.size() : 32u;
        if (need_preparsed) {
            if (!d->descriptor.empty()) {
                if (!info.preparsed.assign(d->descriptor.data(), d->descriptor.size())) info.oom = true;
            } else if (!fill_default_preparsed(info.preparsed, d->usage_page, d->usage, d->vendor_id, d->product_id)) {
                info.oom = true;
            }
        }
        char pathbuf[160];
        snprintf(pathbuf, sizeof pathbuf,
                 "\\\\?\\HID#VID_%04X&PID_%04X#INJ_%08X#{4d1e55b2-f16f-11cf-88cb-001111000030}",
                 (unsigned)d->vendor_id, (unsigned)d->product_id, (unsigned)(uintptr_t)hDevice);
        info.path_ascii = pathbuf;
        pthread_mutex_unlock(&g_rim_lock);
        tt_object_release(inj_o);
        return info;
    }

    /* Check joystick raw input handle */
    if (v >= RIM_JOY_BASE_ && v < RIM_JOY_BASE_ + 0x1000u) {
        tt_joy_info ji = {};
        if (tt_joy_info_of((uint32_t)(v - RIM_JOY_BASE_), &ji)) {
            info.valid = true;
            info.dev_type = 2;
            info.usage_page = 1;
            info.usage = tt_joy_bit(ji.keys, BTN_GAMEPAD) ? 5 : 4;
            info.vid = (USHORT)ji.vendor;
            info.pid = (USHORT)ji.product;
            info.version = (USHORT)ji.version;
            info.source_pid = current_pid();
            info.physical_rect = tt_user32::monitor_rect(0);
            char pathbuf[256];
            tt_joy_hid_path(&ji, pathbuf, sizeof pathbuf);
            info.path_ascii = pathbuf;
            info.preparsed_size = 32;
            if (need_preparsed && !fill_default_preparsed(info.preparsed, info.usage_page, info.usage, info.vid, info.pid)) info.oom = true;
            return info;
        }
    }

    /* Check synthetic pointer device handle range from user32_pointer.cpp (0x50440001..0x504FFFFF) */
    if (v >= 0x50440001u && v <= 0x504FFFFFu) {
        info.valid = true;
        info.dev_type = 2;
        info.usage_page = 0x0Du; /* Digitizer */
        info.usage = 0x04u;      /* Touch Screen */
        info.vid = 0x045Eu;
        info.pid = 0x0910u;
        info.version = 0x0100u;
        info.source_pid = current_pid();
        info.physical_rect = tt_user32::monitor_rect(0);
        char pathbuf[160];
        snprintf(pathbuf, sizeof pathbuf,
                 "\\\\?\\HID#VID_045E&PID_0910#PTR_%08X#{4d1e55b2-f16f-11cf-88cb-001111000030}",
                 (unsigned)v);
        info.path_ascii = pathbuf;
        info.preparsed_size = 32;
        if (need_preparsed && !fill_default_preparsed(info.preparsed, info.usage_page, info.usage, info.vid, info.pid)) info.oom = true;
        return info;
    }

    return info;
}

static void fanout_injected_packet(HANDLE source_dev, DWORD input_type, USHORT usage_page, USHORT usage,
                                   const BYTE *data, size_t len)
{
    std::vector<PinnedEvent> events_to_signal;
    struct PendingCopy {
        void *guest_buf;
        DWORD guest_cap;
        tt::TryBuf payload;
        PinnedEvent ev;
    };
    std::vector<PendingCopy> obs_copies;

    pthread_mutex_lock(&g_rim_lock);
    for (RimRegObj *reg : g_rim_regs) {
        if (!(reg->input_type & input_type)) continue;
        if (reg->usage_page && reg->usage_page != usage_page) continue;
        if (reg->usage && reg->usage != usage) continue;
        RimPacket pkt;
        pkt.source_device = source_dev;
        pkt.input_type = input_type;
        if (!pkt.data.assign(data, len)) continue;
        if (!tt::try_deque_push_ok(reg->queue)) continue;
        reg->queue.push_back(std::move(pkt));
        if (reg->pnp_ev.obj && tt::try_vec_grow(events_to_signal, events_to_signal.size() + 1))
            events_to_signal.push_back(clone_pinned_event_locked(reg->pnp_ev));
    }
    for (RimObserverObj *obs : g_rim_observers) {
        if (!(obs->input_type & input_type)) continue;
        if (obs->usage_page && obs->usage_page != usage_page) continue;
        if (obs->usage && obs->usage != usage) continue;
        if (obs->armed && obs->guest_buf && obs->guest_buf_size > 0) {
            if (!tt::try_vec_grow(obs_copies, obs_copies.size() + 1)) continue;
            PendingCopy pc;
            if (!pc.payload.assign(data, len)) continue;
            obs->armed = false;
            pc.guest_buf = obs->guest_buf;
            pc.guest_cap = obs->guest_buf_size;
            pc.ev = clone_pinned_event_locked(obs->ready_ev);
            obs_copies.push_back(std::move(pc));
        } else {
            RimPacket pkt;
            pkt.source_device = source_dev;
            pkt.input_type = input_type;
            if (!pkt.data.assign(data, len)) continue;
            if (!tt::try_deque_push_ok(obs->pending)) continue;
            obs->pending.push_back(std::move(pkt));
            if (obs->ready_ev.obj && tt::try_vec_grow(events_to_signal, events_to_signal.size() + 1))
                events_to_signal.push_back(clone_pinned_event_locked(obs->ready_ev));
        }
    }
    pthread_mutex_unlock(&g_rim_lock);

    for (auto &pc : obs_copies) {
        size_t n = pc.payload.size() < (size_t)pc.guest_cap ? pc.payload.size() : (size_t)pc.guest_cap;
        if (n > 0) (void)tt_poke_copy(pc.guest_buf, pc.payload.data(), n);
        signal_pinned_event(pc.ev);
        release_pinned_event(pc.ev);
    }
    for (auto &ev : events_to_signal) {
        signal_pinned_event(ev);
        release_pinned_event(ev);
    }
}

/* ============================================================================
 * Group 1: Raw Input Manager (RIM*, 23 exports)
 * ============================================================================ */

static NTSTATUS rim_register_common(
    DWORD dwInputType,
    const UNICODE_STRING_ *pDeviceName,
    DWORD dwUsagePage,
    DWORD dwUsage,
    HANDLE hPnpNotificationEvent,
    void *pfnPnpCallback,
    void *pContext,
    DWORD dwFlags,
    DWORD dwExFlags,
    HANDLE *phRim)
{
    if (!phRim) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(phRim, sizeof(HANDLE))) return RIM_STATUS_ACCESS_VIOLATION;
    if (dwInputType == 0 || (dwInputType & ~RIM_INPUT_MASK_ALL_)) return RIM_STATUS_INVALID_PARAMETER;

    std::u16string filter;
    if (pDeviceName) {
        UNICODE_STRING_ us = {};
        if (!tt_probe_peek_copy(&us, pDeviceName, sizeof us)) return RIM_STATUS_ACCESS_VIOLATION;
        if ((us.Length & 1u) != 0 || us.Length > us.MaximumLength) return RIM_STATUS_INVALID_PARAMETER;
        if (us.Length > 0) {
            if (!us.Buffer) return RIM_STATUS_INVALID_PARAMETER;
            size_t chars = us.Length / sizeof(WCHAR);
            if (!tt::try_str_reset_resize(filter, chars)) return RIM_STATUS_INSUFFICIENT_RESOURCES;
            if (!tt_probe_peek_copy(filter.data(), us.Buffer, us.Length)) return RIM_STATUS_ACCESS_VIOLATION;
        }
    }

    PinnedEvent pinned_ev = pin_event_handle(hPnpNotificationEvent);

    constexpr size_t r_chunk = sizeof(RimPacket) > 512u ? sizeof(RimPacket) : 512u;
    auto *reg = tt::try_alloc_probe(sizeof(RimRegObj) + r_chunk + 16u * sizeof(void *))
        ? new (std::nothrow) RimRegObj() : nullptr;
    if (!reg) {
        release_pinned_event(pinned_ev);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }
    reg->input_type = dwInputType;
    reg->usage_page = dwUsagePage;
    reg->usage = dwUsage;
    reg->flags = dwFlags;
    reg->ex_flags = dwExFlags;
    reg->source_pid = current_pid();
    reg->pnp_ev = pinned_ev;
    reg->pnp_callback = pfnPnpCallback;
    reg->context = pContext;
    reg->device_filter = std::move(filter);

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        release_pinned_event(reg->pnp_ev);
        delete reg;
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }
    o->u.custom.kind = TT_RIM_REG_KIND_;
    o->u.custom.data = reg;
    o->u.custom.destroy = destroy_rim_reg;

    bool inserted = false;
    pthread_mutex_lock(&g_rim_lock);
    if (tt::try_hash_insert_probe(g_rim_regs)) {
        g_rim_regs.insert(reg);
        inserted = true;
    }
    pthread_mutex_unlock(&g_rim_lock);
    if (!inserted) {
        tt_object_release(o);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }

    tt::Ref pin(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!tt_probe_poke_copy(phRim, &h, sizeof h)) {
        tt_handle_close_if(h, o);
        return RIM_STATUS_ACCESS_VIOLATION;
    }
    return RIM_STATUS_SUCCESS;
}

/* Win11 26100 user32!RIMRegisterForInput (@36 = 9 args). */
static WINAPI NTSTATUS tt_RIMRegisterForInput(
    DWORD dwInputType,
    const UNICODE_STRING_ *pDeviceName,
    DWORD dwUsagePage,
    DWORD dwUsage,
    HANDLE hPnpNotificationEvent,
    void *pfnPnpCallback,
    void *pContext,
    DWORD dwFlags,
    HANDLE *phRim)
{
    return rim_register_common(dwInputType, pDeviceName, dwUsagePage, dwUsage,
                               hPnpNotificationEvent, pfnPnpCallback, pContext,
                               dwFlags, 0u, phRim);
}

/* Win11 26100 user32!RIMRegisterForInputEx (@40 = 10 args). */
static WINAPI NTSTATUS tt_RIMRegisterForInputEx(
    DWORD dwInputType,
    const UNICODE_STRING_ *pDeviceName,
    DWORD dwUsagePage,
    DWORD dwUsage,
    HANDLE hPnpNotificationEvent,
    void *pfnPnpCallback,
    void *pContext,
    DWORD dwFlags,
    DWORD dwExFlags,
    HANDLE *phRim)
{
    return rim_register_common(dwInputType, pDeviceName, dwUsagePage, dwUsage,
                               hPnpNotificationEvent, pfnPnpCallback, pContext,
                               dwFlags, dwExFlags, phRim);
}

static WINAPI NTSTATUS tt_RIMUnregisterForInput(HANDLE hRim)
{
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    bool closed = tt_handle_close_if(hRim, o);
    tt_object_release(o);
    return closed ? RIM_STATUS_SUCCESS : RIM_STATUS_INVALID_HANDLE;
}

static WINAPI NTSTATUS tt_RIMAddInputObserver(
    void *pMessageBuffer,
    DWORD cbMessageBuffer,
    HANDLE hInputReadyEvent,
    DWORD dwInputType,
    DWORD dwUsagePage,
    DWORD dwUsage,
    DWORD dwFlags,
    HANDLE *phObserver)
{
    if (!phObserver) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(phObserver, sizeof(HANDLE))) return RIM_STATUS_ACCESS_VIOLATION;
    if (dwInputType == 0 || (dwInputType & ~RIM_INPUT_MASK_ALL_)) return RIM_STATUS_INVALID_PARAMETER;
    if (cbMessageBuffer > 0) {
        if (!pMessageBuffer) return RIM_STATUS_INVALID_PARAMETER;
        if (!tt_probe_write(pMessageBuffer, cbMessageBuffer)) return RIM_STATUS_ACCESS_VIOLATION;
    }

    PinnedEvent pinned_ev = pin_event_handle(hInputReadyEvent);

    constexpr size_t r_chunk = sizeof(RimPacket) > 512u ? sizeof(RimPacket) : 512u;
    auto *obs = tt::try_alloc_probe(sizeof(RimObserverObj) + r_chunk + 16u * sizeof(void *))
        ? new (std::nothrow) RimObserverObj() : nullptr;
    if (!obs) {
        release_pinned_event(pinned_ev);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }
    obs->guest_buf = pMessageBuffer;
    obs->guest_buf_size = cbMessageBuffer;
    obs->ready_ev = pinned_ev;
    obs->input_type = dwInputType;
    obs->usage_page = dwUsagePage;
    obs->usage = dwUsage;
    obs->flags = dwFlags;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        release_pinned_event(obs->ready_ev);
        delete obs;
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }
    o->u.custom.kind = TT_RIM_OBS_KIND_;
    o->u.custom.data = obs;
    o->u.custom.destroy = destroy_rim_observer;

    bool inserted = false;
    pthread_mutex_lock(&g_rim_lock);
    if (tt::try_hash_insert_probe(g_rim_observers)) {
        g_rim_observers.insert(obs);
        inserted = true;
    }
    pthread_mutex_unlock(&g_rim_lock);
    if (!inserted) {
        tt_object_release(o);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }

    tt::Ref pin(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return RIM_STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!tt_probe_poke_copy(phObserver, &h, sizeof h)) {
        tt_handle_close_if(h, o);
        return RIM_STATUS_ACCESS_VIOLATION;
    }
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMRemoveInputObserver(HANDLE hObserver)
{
    tt_object *o = get_custom_obj(hObserver, TT_RIM_OBS_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    bool closed = tt_handle_close_if(hObserver, o);
    tt_object_release(o);
    return closed ? RIM_STATUS_SUCCESS : RIM_STATUS_INVALID_HANDLE;
}

static WINAPI NTSTATUS tt_RIMUpdateInputObserverRegistration(
    HANDLE hObserver,
    DWORD dwFlags,
    void *pMessageBuffer,
    DWORD cbMessageBuffer)
{
    if (cbMessageBuffer > 0) {
        if (!pMessageBuffer) return RIM_STATUS_INVALID_PARAMETER;
        if (!tt_probe_write(pMessageBuffer, cbMessageBuffer)) return RIM_STATUS_ACCESS_VIOLATION;
    }
    tt_object *o = get_custom_obj(hObserver, TT_RIM_OBS_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *obs = static_cast<RimObserverObj *>(o->u.custom.data);

    pthread_mutex_lock(&g_rim_lock);
    obs->flags = dwFlags;
    if (pMessageBuffer || cbMessageBuffer == 0) {
        obs->guest_buf = pMessageBuffer;
        obs->guest_buf_size = cbMessageBuffer;
    }
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMObserveNextInput(HANDLE hObserver)
{
    tt_object *o = get_custom_obj(hObserver, TT_RIM_OBS_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *obs = static_cast<RimObserverObj *>(o->u.custom.data);

    void *dst = nullptr;
    DWORD cap = 0;
    PinnedEvent ev;
    bool has_pkt = false;
    tt::TryBuf payload;

    pthread_mutex_lock(&g_rim_lock);
    ev = clone_pinned_event_locked(obs->ready_ev);
    if (!obs->pending.empty()) {
        obs->armed_gen++;
        has_pkt = true;
        payload = std::move(obs->pending.front().data);
        obs->pending.pop_front();
        dst = obs->guest_buf;
        cap = obs->guest_buf_size;
        obs->armed = false;
    } else {
        /* Disarm while resetting the ready event so a concurrent fanout_injected_packet()
         * buffers into obs->pending instead of delivering+signaling before ResetEvent runs. */
        obs->armed = false;
    }
    pthread_mutex_unlock(&g_rim_lock);

    if (!has_pkt) {
        reset_pinned_event(ev);
        pthread_mutex_lock(&g_rim_lock);
        obs->armed_gen++;
        if (!obs->pending.empty()) {
            has_pkt = true;
            payload = std::move(obs->pending.front().data);
            obs->pending.pop_front();
            dst = obs->guest_buf;
            cap = obs->guest_buf_size;
            obs->armed = false;
        } else {
            obs->armed = true;
        }
        pthread_mutex_unlock(&g_rim_lock);
    }

    tt_object_release(o);

    if (has_pkt) {
        if (dst && cap > 0 && !payload.empty()) {
            size_t n = payload.size() < (size_t)cap ? payload.size() : (size_t)cap;
            if (!tt_poke_copy(dst, payload.data(), n)) {
                release_pinned_event(ev);
                return RIM_STATUS_ACCESS_VIOLATION;
            }
        }
        signal_pinned_event(ev);
    }
    release_pinned_event(ev);
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMReadInput(
    HANDLE hRim,
    HANDLE hDevice,
    void *pBuffer,
    DWORD cbBuffer,
    DWORD dwFlags,
    DWORD *pcbBytesRead,
    void *pAsyncIoStatus)
{
    (void)dwFlags;
    if (cbBuffer > 0 && !pBuffer) return RIM_STATUS_INVALID_PARAMETER;
    if (cbBuffer > 0 && !tt_probe_write(pBuffer, cbBuffer)) return RIM_STATUS_ACCESS_VIOLATION;
    if (pcbBytesRead && !tt_probe_write(pcbBytesRead, sizeof(DWORD))) return RIM_STATUS_ACCESS_VIOLATION;
    if (pAsyncIoStatus && !tt_probe_write(pAsyncIoStatus, sizeof(RIM_IO_STATUS_BLOCK_)))
        return RIM_STATUS_ACCESS_VIOLATION;

    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *reg = static_cast<RimRegObj *>(o->u.custom.data);

    tt::TryBuf pkt_data;
    bool found = false;
    bool too_small = false;
    DWORD need_bytes = 0;

    pthread_mutex_lock(&g_rim_lock);
    for (auto it = reg->queue.begin(); it != reg->queue.end(); ++it) {
        if (hDevice && it->source_device != hDevice) continue;
        need_bytes = (DWORD)it->data.size();
        if (need_bytes > cbBuffer) {
            too_small = true;
        } else {
            pkt_data = std::move(it->data);
            reg->queue.erase(it);
            found = true;
        }
        break;
    }
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);

    if (too_small) {
        if (pcbBytesRead && !tt_poke_copy(pcbBytesRead, &need_bytes, sizeof need_bytes)) return RIM_STATUS_ACCESS_VIOLATION;
        if (pAsyncIoStatus) {
            RIM_IO_STATUS_BLOCK_ iosb = {};
            iosb.Status = RIM_STATUS_BUFFER_TOO_SMALL;
            iosb.Information = need_bytes;
            if (!tt_poke_copy(pAsyncIoStatus, &iosb, sizeof iosb)) return RIM_STATUS_ACCESS_VIOLATION;
        }
        return RIM_STATUS_BUFFER_TOO_SMALL;
    }

    if (found) {
        DWORD n = (DWORD)pkt_data.size();
        if (n > 0 && !tt_poke_copy(pBuffer, pkt_data.data(), n)) return RIM_STATUS_ACCESS_VIOLATION;
        if (pcbBytesRead && !tt_poke_copy(pcbBytesRead, &n, sizeof n)) return RIM_STATUS_ACCESS_VIOLATION;
        if (pAsyncIoStatus) {
            RIM_IO_STATUS_BLOCK_ iosb = {};
            iosb.Status = RIM_STATUS_SUCCESS;
            iosb.Information = n;
            if (!tt_poke_copy(pAsyncIoStatus, &iosb, sizeof iosb)) return RIM_STATUS_ACCESS_VIOLATION;
        }
        return RIM_STATUS_SUCCESS;
    }

    DWORD zero = 0;
    if (pcbBytesRead && !tt_poke_copy(pcbBytesRead, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
    if (pAsyncIoStatus) {
        RIM_IO_STATUS_BLOCK_ iosb = {};
        iosb.Status = RIM_STATUS_PENDING;
        iosb.Information = 0;
        if (!tt_poke_copy(pAsyncIoStatus, &iosb, sizeof iosb)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_PENDING;
    }
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMFreeInputBuffer(HANDLE hRim, void *pInputBuffer)
{
    if (!pInputBuffer) return RIM_STATUS_INVALID_PARAMETER;
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *reg = static_cast<RimRegObj *>(o->u.custom.data);

    bool owned = false;
    pthread_mutex_lock(&g_rim_lock);
    auto it = reg->tracked_buffers.find(pInputBuffer);
    if (it != reg->tracked_buffers.end()) {
        reg->tracked_buffers.erase(it);
        owned = true;
    }
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);

    if (owned) {
        typedef HANDLE (WINAPI *gph_t)(void);
        typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
        static void *s1 = nullptr, *s2 = nullptr;
        auto pGph = cached_fn<gph_t>(&s1, "kernel32", "GetProcessHeap");
        auto pHf = cached_fn<hf_t>(&s2, "kernel32", "HeapFree");
        if (pGph && pHf) {
            HANDLE heap = pGph();
            if (heap) pHf(heap, 0u, pInputBuffer);
        }
    }
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMAreSiblingDevices(HANDLE hDevice1, HANDLE hDevice2, BOOL *pbAreSiblings)
{
    if (!pbAreSiblings) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pbAreSiblings, sizeof(BOOL))) return RIM_STATUS_ACCESS_VIOLATION;
    ResolvedDevInfo d1 = resolve_device_info(hDevice1);
    ResolvedDevInfo d2 = resolve_device_info(hDevice2);
    if (!d1.valid || !d2.valid) return RIM_STATUS_INVALID_HANDLE;

    BOOL sib = FALSE;
    if (hDevice1 == hDevice2) {
        sib = TRUE;
    } else if (d1.vid != 0 && d1.vid == d2.vid && d1.pid == d2.pid && d1.is_injected == d2.is_injected) {
        sib = TRUE;
    }
    if (!tt_poke_copy(pbAreSiblings, &sib, sizeof sib)) return RIM_STATUS_ACCESS_VIOLATION;
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMDeviceIoControl(
    HANDLE hRim,
    HANDLE hDevice,
    DWORD dwIoControlCode,
    const void *lpInBuffer,
    DWORD nInBufferSize,
    void *lpOutBuffer,
    DWORD nOutBufferSize,
    DWORD *lpBytesReturned,
    DWORD dwFlags)
{
    (void)dwFlags;
    if (nInBufferSize > 0 && (!lpInBuffer || !tt_probe_read(lpInBuffer, nInBufferSize)))
        return lpInBuffer ? RIM_STATUS_ACCESS_VIOLATION : RIM_STATUS_INVALID_PARAMETER;
    if (nOutBufferSize > 0 && (!lpOutBuffer || !tt_probe_write(lpOutBuffer, nOutBufferSize)))
        return lpOutBuffer ? RIM_STATUS_ACCESS_VIOLATION : RIM_STATUS_INVALID_PARAMETER;
    if (lpBytesReturned && !tt_probe_write(lpBytesReturned, sizeof(DWORD)))
        return RIM_STATUS_ACCESS_VIOLATION;

    tt_object *rim_o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!rim_o) return RIM_STATUS_INVALID_HANDLE;
    tt_object_release(rim_o);

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    tt::TryBuf in_copy;
    if (nInBufferSize > 0 && !rim_peek_buf(in_copy, lpInBuffer, nInBufferSize))
        return RIM_STATUS_INSUFFICIENT_RESOURCES;

    if (dwIoControlCode == IOCTL_HID_GET_COLLECTION_INFORMATION_) {
        DWORD need = (DWORD)sizeof(HID_COLLECTION_INFORMATION_);
        if (nOutBufferSize < need) {
            if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &need, sizeof need)) return RIM_STATUS_ACCESS_VIOLATION;
            return RIM_STATUS_BUFFER_TOO_SMALL;
        }
        HID_COLLECTION_INFORMATION_ ci = {};
        ci.DescriptorSize = (ULONG)dev.preparsed_size;
        ci.Polled = FALSE;
        ci.VendorID = dev.vid;
        ci.ProductID = dev.pid;
        ci.VersionNumber = dev.version;
        if (!tt_poke_copy(lpOutBuffer, &ci, sizeof ci)) return RIM_STATUS_ACCESS_VIOLATION;
        if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &need, sizeof need)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_SUCCESS;
    }

    if (dwIoControlCode == IOCTL_HID_GET_FEATURE_) {
        if (nOutBufferSize == 0) return RIM_STATUS_INVALID_PARAMETER;
        BYTE report_id = 0;
        if (!tt_peek_u8(lpOutBuffer, &report_id)) return RIM_STATUS_ACCESS_VIOLATION;
        tt::TryBuf feat;
        bool found = false, oom = false;
        tt_object *inj_o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
        if (inj_o) {
            auto *d = static_cast<InjDeviceObj *>(inj_o->u.custom.data);
            pthread_mutex_lock(&g_rim_lock);
            auto it = d->feature_reports.find(report_id);
            if (it != d->feature_reports.end()) {
                if (feat.assign(it->second.data(), it->second.size())) found = true;
                else oom = true;
            }
            pthread_mutex_unlock(&g_rim_lock);
            tt_object_release(inj_o);
        }
        if (oom) return RIM_STATUS_INSUFFICIENT_RESOURCES;
        if (!found) {
            DWORD zero = 0;
            if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
            return RIM_STATUS_NOT_SUPPORTED;
        }
        if (feat.size() > nOutBufferSize) {
            DWORD need = (DWORD)feat.size();
            if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &need, sizeof need)) return RIM_STATUS_ACCESS_VIOLATION;
            return RIM_STATUS_BUFFER_TOO_SMALL;
        }
        if (!tt_poke_copy(lpOutBuffer, feat.data(), feat.size())) return RIM_STATUS_ACCESS_VIOLATION;
        DWORD written = (DWORD)feat.size();
        if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &written, sizeof written)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_SUCCESS;
    }

    if (dwIoControlCode == IOCTL_HID_SET_FEATURE_) {
        if (in_copy.empty()) return RIM_STATUS_INVALID_PARAMETER;
        BYTE report_id = in_copy.bytes()[0];
        tt_object *inj_o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
        if (inj_o) {
            auto *d = static_cast<InjDeviceObj *>(inj_o->u.custom.data);
            bool oom = false;
            pthread_mutex_lock(&g_rim_lock);
            auto it = d->feature_reports.find(report_id);
            if (it != d->feature_reports.end()) it->second = std::move(in_copy);
            else if (!tt::try_hash_insert_probe(d->feature_reports)) oom = true;
            else d->feature_reports.emplace(report_id, std::move(in_copy));
            pthread_mutex_unlock(&g_rim_lock);
            tt_object_release(inj_o);
            if (oom) return RIM_STATUS_INSUFFICIENT_RESOURCES;
        }
        DWORD zero = 0;
        if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_SUCCESS;
    }

    if (dwIoControlCode == IOCTL_HID_GET_INPUT_REPORT_) {
        tt::TryBuf rep;
        bool oom = false;
        tt_object *inj_o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
        if (inj_o) {
            auto *d = static_cast<InjDeviceObj *>(inj_o->u.custom.data);
            pthread_mutex_lock(&g_rim_lock);
            if (!d->last_input_report.empty() && !rep.assign(d->last_input_report.data(), d->last_input_report.size())) oom = true;
            pthread_mutex_unlock(&g_rim_lock);
            tt_object_release(inj_o);
        }
        if (oom) return RIM_STATUS_INSUFFICIENT_RESOURCES;
        if (rep.empty()) {
            DWORD zero = 0;
            if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
            return RIM_STATUS_SUCCESS;
        }
        if (rep.size() > nOutBufferSize) {
            DWORD need = (DWORD)rep.size();
            if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &need, sizeof need)) return RIM_STATUS_ACCESS_VIOLATION;
            return RIM_STATUS_BUFFER_TOO_SMALL;
        }
        if (!tt_poke_copy(lpOutBuffer, rep.data(), rep.size())) return RIM_STATUS_ACCESS_VIOLATION;
        DWORD written = (DWORD)rep.size();
        if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &written, sizeof written)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_SUCCESS;
    }

    if (dwIoControlCode == IOCTL_HID_SET_OUTPUT_REPORT_) {
        if (in_copy.empty()) return RIM_STATUS_INVALID_PARAMETER;
        tt_object *inj_o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
        if (inj_o) {
            auto *d = static_cast<InjDeviceObj *>(inj_o->u.custom.data);
            pthread_mutex_lock(&g_rim_lock);
            d->last_output_report = std::move(in_copy);
            pthread_mutex_unlock(&g_rim_lock);
            tt_object_release(inj_o);
        }
        DWORD zero = 0;
        if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
        return RIM_STATUS_SUCCESS;
    }

    DWORD zero = 0;
    if (lpBytesReturned && !tt_poke_copy(lpBytesReturned, &zero, sizeof zero)) return RIM_STATUS_ACCESS_VIOLATION;
    return RIM_STATUS_NOT_SUPPORTED;
}

static NTSTATUS rim_get_preparsed_common(HANDLE hDevice, void *pPreparsedData, DWORD *pcbPreparsedData)
{
    if (!pcbPreparsedData) return RIM_STATUS_INVALID_PARAMETER;
    DWORD cap = 0;
    if (!tt_probe_write(pcbPreparsedData, sizeof(DWORD)) || !tt_peek_copy(&cap, pcbPreparsedData, sizeof cap))
        return RIM_STATUS_ACCESS_VIOLATION;

    ResolvedDevInfo dev = resolve_device_info(hDevice, pPreparsedData != nullptr);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;
    if (dev.oom) return RIM_STATUS_INSUFFICIENT_RESOURCES;

    DWORD need = (DWORD)dev.preparsed_size;

    if (!pPreparsedData) {
        return tt_poke_copy(pcbPreparsedData, &need, sizeof need) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
    }
    if (cap < need) {
        return tt_poke_copy(pcbPreparsedData, &need, sizeof need) ? RIM_STATUS_BUFFER_TOO_SMALL : RIM_STATUS_ACCESS_VIOLATION;
    }
    if (need > 0) {
        if (!tt_probe_write(pPreparsedData, need) || !tt_poke_copy(pPreparsedData, dev.preparsed.data(), need))
            return RIM_STATUS_ACCESS_VIOLATION;
    }
    return tt_poke_copy(pcbPreparsedData, &need, sizeof need) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RIMGetDevicePreparsedData(
    HANDLE hRim,
    HANDLE hDevice,
    void *pPreparsedData,
    DWORD *pcbPreparsedData)
{
    if (!pcbPreparsedData) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pcbPreparsedData, sizeof(DWORD))) return RIM_STATUS_ACCESS_VIOLATION;
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    tt_object_release(o);
    return rim_get_preparsed_common(hDevice, pPreparsedData, pcbPreparsedData);
}

static WINAPI NTSTATUS tt_RIMGetDevicePreparsedDataLockfree(
    HANDLE hDevice,
    void *pPreparsedData,
    DWORD *pcbPreparsedData)
{
    return rim_get_preparsed_common(hDevice, pPreparsedData, pcbPreparsedData);
}

static NTSTATUS rim_get_properties_common(HANDLE hDevice, void *pProperties)
{
    if (!pProperties) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pProperties, sizeof(RIM_DEVICE_PROPERTIES_))) return RIM_STATUS_ACCESS_VIOLATION;

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    RIM_DEVICE_PROPERTIES_ props = {};
    props.dwDeviceType = dev.dev_type;
    props.dwFlags = dev.flags;
    props.usUsagePage = dev.usage_page;
    props.usUsage = dev.usage;
    props.wVendorId = dev.vid;
    props.wProductId = dev.pid;
    props.wVersionNumber = dev.version;
    props.rcPhysical = dev.physical_rect;
    return tt_poke_copy(pProperties, &props, sizeof props) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RIMGetDeviceProperties(HANDLE hRim, HANDLE hDevice, void *pProperties)
{
    if (!pProperties) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pProperties, sizeof(RIM_DEVICE_PROPERTIES_))) return RIM_STATUS_ACCESS_VIOLATION;
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    tt_object_release(o);
    return rim_get_properties_common(hDevice, pProperties);
}

static WINAPI NTSTATUS tt_RIMGetDevicePropertiesLockfree(HANDLE hDevice, void *pProperties)
{
    return rim_get_properties_common(hDevice, pProperties);
}

static WINAPI NTSTATUS tt_RIMGetPhysicalDeviceRect(HANDLE hRim, HANDLE hDevice, RECT *pRect)
{
    if (!pRect) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pRect, sizeof(RECT))) return RIM_STATUS_ACCESS_VIOLATION;

    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    tt_object_release(o);

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    return tt_poke_copy(pRect, &dev.physical_rect, sizeof(RECT)) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RIMGetSourceProcessId(HANDLE hRim, HANDLE hDevice, DWORD *pdwProcessId)
{
    if (!pdwProcessId) return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(pdwProcessId, sizeof(DWORD))) return RIM_STATUS_ACCESS_VIOLATION;

    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    tt_object_release(o);

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    DWORD pid = dev.source_pid ? dev.source_pid : current_pid();
    return tt_poke_copy(pdwProcessId, &pid, sizeof pid) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RIMOnPnpNotification(HANDLE hRim)
{
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *reg = static_cast<RimRegObj *>(o->u.custom.data);

    PinnedEvent ev;
    pthread_mutex_lock(&g_rim_lock);
    reg->pnp_seq++;
    ev = clone_pinned_event_locked(reg->pnp_ev);
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    signal_pinned_event(ev);
    release_pinned_event(ev);
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMOnAsyncPnpWorkNotification(HANDLE hRim)
{
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *reg = static_cast<RimRegObj *>(o->u.custom.data);

    PinnedEvent ev;
    pthread_mutex_lock(&g_rim_lock);
    reg->async_pnp_seq++;
    ev = clone_pinned_event_locked(reg->pnp_ev);
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    signal_pinned_event(ev);
    release_pinned_event(ev);
    return RIM_STATUS_SUCCESS;
}

/* Win11 26100 user32!RIMOnTimerNotification (@4 = 1 arg). */
static WINAPI NTSTATUS tt_RIMOnTimerNotification(HANDLE hRim)
{
    tt_object *o = get_custom_obj(hRim, TT_RIM_REG_KIND_);
    if (!o) return RIM_STATUS_INVALID_HANDLE;
    auto *reg = static_cast<RimRegObj *>(o->u.custom.data);

    pthread_mutex_lock(&g_rim_lock);
    reg->timer_seq++;
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMQueryDevicePath(HANDLE hDevice, UNICODE_STRING_ *pDevicePath)
{
    if (!pDevicePath) return RIM_STATUS_INVALID_PARAMETER;
    UNICODE_STRING_ us = {};
    if (!tt_probe_write(pDevicePath, sizeof(UNICODE_STRING_)) || !tt_peek_copy(&us, pDevicePath, sizeof us))
        return RIM_STATUS_ACCESS_VIOLATION;

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    std::vector<WCHAR> wpath(dev.path_ascii.size() + 1u, 0);
    for (size_t i = 0; i < dev.path_ascii.size(); i++)
        wpath[i] = (WCHAR)(unsigned char)dev.path_ascii[i];

    size_t str_bytes = dev.path_ascii.size() * sizeof(WCHAR);
    if (str_bytes > 0xFFFEu) return RIM_STATUS_BUFFER_TOO_SMALL;

    if (!us.Buffer || us.MaximumLength < str_bytes) {
        us.Length = (USHORT)str_bytes;
        return tt_poke_copy(pDevicePath, &us, sizeof us) ? RIM_STATUS_BUFFER_TOO_SMALL : RIM_STATUS_ACCESS_VIOLATION;
    }
    size_t copy_bytes = (us.MaximumLength >= str_bytes + sizeof(WCHAR)) ? (str_bytes + sizeof(WCHAR)) : str_bytes;
    if (copy_bytes > 0 && !tt_poke_copy(us.Buffer, wpath.data(), copy_bytes)) return RIM_STATUS_ACCESS_VIOLATION;
    us.Length = (USHORT)str_bytes;
    return tt_poke_copy(pDevicePath, &us, sizeof us) ? RIM_STATUS_SUCCESS : RIM_STATUS_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_RIMSetExtendedDeviceProperty(HANDLE hDevice, const void *pProperty, DWORD cbProperty)
{
    if (!pProperty || cbProperty < sizeof(DWORD))
        return RIM_STATUS_INVALID_PARAMETER;
    if (!tt_probe_read(pProperty, cbProperty)) return RIM_STATUS_ACCESS_VIOLATION;

    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) return RIM_STATUS_INVALID_HANDLE;

    tt::TryBuf blob;
    if (!rim_peek_buf(blob, pProperty, cbProperty)) return RIM_STATUS_INSUFFICIENT_RESOURCES;
    DWORD prop_id = 0;
    memcpy(&prop_id, blob.data(), sizeof prop_id);

    pthread_mutex_lock(&g_rim_lock);
    ExtPropKey key{ (uintptr_t)hDevice, prop_id };
    auto it = g_ext_dev_props.find(key);
    if (it != g_ext_dev_props.end()) {
        it->second = std::move(blob);
    } else {
        if (!tt::try_hash_insert_probe(g_ext_dev_props)) {
            pthread_mutex_unlock(&g_rim_lock);
            return RIM_STATUS_INSUFFICIENT_RESOURCES;
        }
        g_ext_dev_props.emplace(key, std::move(blob));
    }
    pthread_mutex_unlock(&g_rim_lock);
    return RIM_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_RIMSetTestModeStatus(BOOL bEnable)
{
    __atomic_store_n(&g_rim_test_mode, bEnable ? 1u : 0u, __ATOMIC_RELEASE);
    return RIM_STATUS_SUCCESS;
}

/* ============================================================================
 * Group 2: Synthetic Input Injection (11 exports)
 * ============================================================================ */

static HANDLE alloc_inj_device_handle(InjDeviceObj *d, tt::Ref *out_pin)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        destroy_inj_device(d);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    o->u.custom.kind = TT_INJ_DEV_KIND_;
    o->u.custom.data = d;
    o->u.custom.destroy = destroy_inj_device;

    /* Hold an extra ref across tt_handle_alloc & caller poke rollback (prevents d->self_handle race and handle-slot ABA). */
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
    tt::Ref pin(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    pthread_mutex_lock(&g_rim_lock);
    d->self_handle = h;
    pthread_mutex_unlock(&g_rim_lock);
    if (out_pin) *out_pin = std::move(pin);
    return h;
}

static WINAPI BOOL tt_InitializeGenericHidInjection(const void *pDeviceInfo, HANDLE *phDevice)
{
    if (!pDeviceInfo || !phDevice) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    INJ_GENERIC_HID_INFO_ info = {};
    if (!tt_peek_copy(&info, pDeviceInfo, sizeof info) || !tt_probe_write(phDevice, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (info.usUsagePage == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }

    auto *d = new (std::nothrow) InjDeviceObj();
    if (!d) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    d->cls = INJ_CLASS_GENERIC_HID;
    d->usage_page = info.usUsagePage;
    d->usage = info.usUsage;
    d->vendor_id = info.wVendorId ? info.wVendorId : 0x045Eu;
    d->product_id = info.wProductId ? info.wProductId : (USHORT)(0x0900u + (__atomic_fetch_add(&g_next_inj_pid_seq, 1u, __ATOMIC_RELAXED) & 0xFFu));
    d->version = info.wVersionNumber ? info.wVersionNumber : 0x0100u;
    d->flags = info.wFlags;
    d->source_pid = current_pid();
    d->monitor = HMONITOR_OF(0);
    d->physical_rect = tt_user32::monitor_rect(0);

    tt::Ref pin;
    HANDLE h = alloc_inj_device_handle(d, &pin);
    if (!h) return FALSE;
    if (!tt_poke_copy(phDevice, &h, sizeof h)) {
        tt_handle_close_if(h, pin.get());
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_InitializeInputDeviceInjection(
    USHORT usUsagePage,
    USHORT usUsage,
    const void *pDeviceInfo,
    DWORD cbDeviceInfo,
    HMONITOR hMonitor,
    DWORD dwFlags,
    HANDLE *phDevice)
{
    if (!phDevice || usUsagePage == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(phDevice, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    tt::TryBuf desc;
    if (cbDeviceInfo > 0) {
        if (!pDeviceInfo) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(pDeviceInfo, cbDeviceInfo)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        if (!rim_peek_buf(desc, pDeviceInfo, cbDeviceInfo)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    int mon_idx = 0;
    if (hMonitor) {
        mon_idx = tt_user32::monitor_index(hMonitor);
        if (mon_idx < 0 || mon_idx >= tt_wl_monitor_count()) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    auto *d = new (std::nothrow) InjDeviceObj();
    if (!d) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    d->cls = INJ_CLASS_INPUT_DEV;
    d->usage_page = usUsagePage;
    d->usage = usUsage;
    d->vendor_id = 0x045Eu;
    d->product_id = (USHORT)(0x0920u + (__atomic_fetch_add(&g_next_inj_pid_seq, 1u, __ATOMIC_RELAXED) & 0x3Fu));
    d->version = 0x0100u;
    d->flags = dwFlags;
    d->monitor = hMonitor ? hMonitor : HMONITOR_OF(0);
    d->physical_rect = tt_user32::monitor_rect(mon_idx);
    d->source_pid = current_pid();
    d->descriptor = std::move(desc);

    tt::Ref pin;
    HANDLE h = alloc_inj_device_handle(d, &pin);
    if (!h) return FALSE;
    if (!tt_poke_copy(phDevice, &h, sizeof h)) {
        tt_handle_close_if(h, pin.get());
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static BOOL init_pointer_injection_common(
    DWORD pointerType,
    ULONG maxCount,
    HMONITOR hMonitor,
    DWORD dwMode,
    DWORD dwFlags,
    HANDLE *phDevice)
{
    if (!phDevice) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(phDevice, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (dwFlags & ~0xFFFFu) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD eff_mode = dwMode == 0 ? POINTER_FEEDBACK_DEFAULT_ : dwMode;
    if (eff_mode != POINTER_FEEDBACK_DEFAULT_ &&
        eff_mode != POINTER_FEEDBACK_INDIRECT_ &&
        eff_mode != POINTER_FEEDBACK_NONE_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pointerType == PT_TOUCH_) {
        if (maxCount == 0 || maxCount > 256u) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    } else if (pointerType == PT_PEN_) {
        if (maxCount != 1u) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    } else if (pointerType == PT_TOUCHPAD_) {
        if (maxCount == 0 || maxCount > 5u) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    } else {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }

    int mon_idx = 0;
    if (hMonitor) {
        mon_idx = tt_user32::monitor_index(hMonitor);
        if (mon_idx < 0 || mon_idx >= tt_wl_monitor_count()) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    HANDLE synth = nullptr;
    if (pointerType == PT_TOUCH_ || pointerType == PT_PEN_) {
        typedef HANDLE (WINAPI *cspd_t)(DWORD, ULONG, DWORD);
        static void *slot = nullptr;
        auto fn = cached_fn<cspd_t>(&slot, "user32", "CreateSyntheticPointerDevice");
        if (fn) {
            synth = fn(pointerType, maxCount, eff_mode);
            if (!synth) return FALSE;
        }
    }

    auto *d = new (std::nothrow) InjDeviceObj();
    if (!d) {
        if (synth) {
            typedef void (WINAPI *dspd_t)(HANDLE);
            static void *dslot = nullptr;
            auto dfn = cached_fn<dspd_t>(&dslot, "user32", "DestroySyntheticPointerDevice");
            if (dfn) dfn(synth);
        }
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    d->cls = INJ_CLASS_POINTER;
    d->synth_pointer_handle = synth;
    d->pointer_type = pointerType;
    d->max_contacts = maxCount;
    d->feedback_mode = eff_mode;
    d->monitor = hMonitor ? hMonitor : HMONITOR_OF(0);
    d->physical_rect = tt_user32::monitor_rect(mon_idx);
    d->flags = dwFlags;
    d->usage_page = 0x0Du; /* Digitizer */
    d->usage = (pointerType == PT_PEN_) ? 0x02u : (pointerType == PT_TOUCHPAD_ ? 0x05u : 0x04u);
    d->vendor_id = 0x045Eu;
    d->product_id = (USHORT)(0x0940u + pointerType);
    d->version = 0x0100u;
    d->source_pid = current_pid();

    tt::Ref pin;
    HANDLE h = alloc_inj_device_handle(d, &pin);
    if (!h) return FALSE;
    if (!tt_poke_copy(phDevice, &h, sizeof h)) {
        tt_handle_close_if(h, pin.get());
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_InitializePointerDeviceInjection(
    DWORD pointerType,
    ULONG maxCount,
    HMONITOR hMonitor,
    DWORD dwMode,
    HANDLE *phDevice)
{
    return init_pointer_injection_common(pointerType, maxCount, hMonitor, dwMode, 0u, phDevice);
}

static WINAPI BOOL tt_InitializePointerDeviceInjectionEx(
    DWORD pointerType,
    ULONG maxCount,
    HMONITOR hMonitor,
    DWORD dwMode,
    DWORD dwFlags,
    HANDLE *phDevice)
{
    return init_pointer_injection_common(pointerType, maxCount, hMonitor, dwMode, dwFlags, phDevice);
}

static WINAPI BOOL tt_InjectDeviceInput(HANDLE hDevice, const void *pInputData, DWORD cbInputData)
{
    if (!pInputData || cbInputData == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pInputData, cbInputData)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    tt_object *o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (!o) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    auto *d = static_cast<InjDeviceObj *>(o->u.custom.data);

    tt::TryBuf payload, stored;
    if (!rim_peek_buf(payload, pInputData, cbInputData) || !stored.assign(payload.data(), payload.size())) {
        tt_object_release(o);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    USHORT up = 0, u = 0;
    DWORD rim_type = RIM_INPUT_HID_;
    pthread_mutex_lock(&g_rim_lock);
    d->last_input_report = std::move(stored);
    d->injected_count++;
    up = d->usage_page;
    u = d->usage;
    if (d->cls == INJ_CLASS_POINTER) {
        rim_type = (d->pointer_type == PT_PEN_) ? RIM_INPUT_PEN_ :
                   (d->pointer_type == PT_TOUCHPAD_ ? RIM_INPUT_TOUCHPAD_ : RIM_INPUT_TOUCH_);
    } else if (up == 1 && u == 2) {
        rim_type = RIM_INPUT_MOUSE_;
    } else if (up == 1 && u == 6) {
        rim_type = RIM_INPUT_KEYBOARD_;
    }
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    tt_user32::note_input();
    fanout_injected_packet(hDevice, rim_type, up, u, payload.bytes(), payload.size());
    return TRUE;
}

static WINAPI BOOL tt_InjectGenericHidInput(HANDLE hDevice, const void *pReport, DWORD cbReport)
{
    if (!pReport || cbReport == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pReport, cbReport)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    tt_object *o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (!o) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    auto *d = static_cast<InjDeviceObj *>(o->u.custom.data);

    tt::TryBuf payload, stored;
    if (!rim_peek_buf(payload, pReport, cbReport) || !stored.assign(payload.data(), payload.size())) {
        tt_object_release(o);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    USHORT up = 0, u = 0;
    pthread_mutex_lock(&g_rim_lock);
    d->last_input_report = std::move(stored);
    d->injected_count++;
    up = d->usage_page;
    u = d->usage;
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    tt_user32::note_input();
    fanout_injected_packet(hDevice, RIM_INPUT_HID_, up, u, payload.bytes(), payload.size());
    return TRUE;
}

static BOOL dispatch_via_guest_sendinput(const INPUT_U32_ *inputs, size_t count)
{
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    typedef UINT (WINAPI *si_t)(UINT, INPUT_U32_ *, int);
    static void *s1 = nullptr, *s2 = nullptr, *s3 = nullptr, *s4 = nullptr;
    auto pGph = cached_fn<gph_t>(&s1, "kernel32", "GetProcessHeap");
    auto pHa = cached_fn<ha_t>(&s2, "kernel32", "HeapAlloc");
    auto pHf = cached_fn<hf_t>(&s3, "kernel32", "HeapFree");
    auto pSi = cached_fn<si_t>(&s4, "user32", "SendInput");
    if (!pGph || !pHa || !pHf || !pSi) return FALSE;

    size_t bytes = 0;
    if (!tt::checked_mul(count, sizeof(INPUT_U32_), &bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE heap = pGph();
    if (!heap) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    auto *gbuf = static_cast<INPUT_U32_ *>(pHa(heap, 8u /* HEAP_ZERO_MEMORY */, bytes));
    if (!gbuf) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    memcpy(gbuf, inputs, bytes);
    UINT sent = pSi((UINT)count, gbuf, (int)sizeof(INPUT_U32_));
    pHf(heap, 0u, gbuf);
    return sent == (UINT)count ? TRUE : FALSE;
}

static WINAPI BOOL tt_InjectKeyboardInput(const void *pInputs, UINT32 count)
{
    if (!pInputs || count == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(KEYBDINPUT_U32_), &bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pInputs, bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::unique_ptr<INPUT_U32_[]> wrapped(new (std::nothrow) INPUT_U32_[count]());
    if (!wrapped) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT32 i = 0; i < count; i++) {
        wrapped[i].type = 1u; /* INPUT_KEYBOARD */
        if (!tt_peek_copy(&wrapped[i].ki, (const BYTE *)pInputs + (size_t)i * sizeof(KEYBDINPUT_U32_), sizeof(KEYBDINPUT_U32_))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    BOOL ok = dispatch_via_guest_sendinput(wrapped.get(), count);
    if (ok) {
        for (UINT32 i = 0; i < count; i++) {
            fanout_injected_packet((HANDLE)RIM_DEV_KEYBOARD_, RIM_INPUT_KEYBOARD_, 1u, 6u,
                                   (const BYTE *)&wrapped[i].ki, sizeof(KEYBDINPUT_U32_));
        }
    }
    return ok;
}

static WINAPI BOOL tt_InjectMouseInput(const void *pInputs, UINT32 count)
{
    if (!pInputs || count == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(MOUSEINPUT_U32_), &bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pInputs, bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::unique_ptr<INPUT_U32_[]> wrapped(new (std::nothrow) INPUT_U32_[count]());
    if (!wrapped) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT32 i = 0; i < count; i++) {
        wrapped[i].type = 0u; /* INPUT_MOUSE */
        if (!tt_peek_copy(&wrapped[i].mi, (const BYTE *)pInputs + (size_t)i * sizeof(MOUSEINPUT_U32_), sizeof(MOUSEINPUT_U32_))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    BOOL ok = dispatch_via_guest_sendinput(wrapped.get(), count);
    if (ok) {
        for (UINT32 i = 0; i < count; i++) {
            fanout_injected_packet((HANDLE)RIM_DEV_MOUSE_, RIM_INPUT_MOUSE_, 1u, 2u,
                                   (const BYTE *)&wrapped[i].mi, sizeof(MOUSEINPUT_U32_));
        }
    }
    return ok;
}

static WINAPI BOOL tt_InjectPointerInput(HANDLE hDevice, const void *pPointerInfo, UINT32 count)
{
    if (!pPointerInfo || count == 0 || count > 256u) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(POINTER_TYPE_INFO_MIN_), &bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pPointerInfo, bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    tt_object *o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (!o) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    auto *d = static_cast<InjDeviceObj *>(o->u.custom.data);

    HANDLE synth = nullptr;
    ULONG max_c = 0;
    DWORD ptype = 0;
    USHORT up = 0, u = 0;
    pthread_mutex_lock(&g_rim_lock);
    bool is_ptr = (d->cls == INJ_CLASS_POINTER);
    synth = d->synth_pointer_handle;
    max_c = d->max_contacts;
    ptype = d->pointer_type;
    up = d->usage_page;
    u = d->usage;
    pthread_mutex_unlock(&g_rim_lock);

    if (!is_ptr || count > max_c) {
        tt_object_release(o);
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Keep o ref-held across InjectSyntheticPointerInput so concurrent RemoveInjectionDevice
     * cannot run destroy_inj_device() -> DestroySyntheticPointerDevice(synth) mid-call. */
    BOOL ok = TRUE;
    if (synth) {
        typedef BOOL (WINAPI *ispi_t)(HANDLE, const void *, UINT32);
        static void *slot = nullptr;
        auto fn = cached_fn<ispi_t>(&slot, "user32", "InjectSyntheticPointerInput");
        if (fn) ok = fn(synth, pPointerInfo, count);
    } else {
        tt_user32::note_input();
    }

    if (ok) {
        pthread_mutex_lock(&g_rim_lock);
        d->injected_count++;
        pthread_mutex_unlock(&g_rim_lock);
    }
    tt_object_release(o);

    if (ok) {
        BYTE hdr[16] = {};
        size_t copy_n = bytes < sizeof(hdr) ? bytes : sizeof(hdr);
        if (!tt_peek_copy(hdr, pPointerInfo, copy_n)) memset(hdr, 0, sizeof(hdr));
        DWORD rim_type = (ptype == PT_PEN_) ? RIM_INPUT_PEN_ :
                         (ptype == PT_TOUCHPAD_ ? RIM_INPUT_TOUCHPAD_ : RIM_INPUT_TOUCH_);
        fanout_injected_packet(hDevice, rim_type, up, u, hdr, copy_n);
    }
    return ok;
}

static WINAPI BOOL tt_RemoveInjectionDevice(HANDLE hDevice)
{
    tt_object *o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (!o) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    bool closed = tt_handle_close_if(hDevice, o);
    tt_object_release(o);
    if (!closed) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetFeatureReportResponse(HANDLE hDevice, const void *pReport, DWORD cbReport)
{
    if (!pReport || cbReport == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pReport, cbReport)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    tt_object *o = get_custom_obj(hDevice, TT_INJ_DEV_KIND_);
    if (!o) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    auto *d = static_cast<InjDeviceObj *>(o->u.custom.data);

    tt::TryBuf rep;
    if (!rim_peek_buf(rep, pReport, cbReport)) {
        tt_object_release(o);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    BYTE report_id = rep.bytes()[0];

    bool oom = false;
    pthread_mutex_lock(&g_rim_lock);
    auto it = d->feature_reports.find(report_id);
    if (it != d->feature_reports.end()) it->second = std::move(rep);
    else if (!tt::try_hash_insert_probe(d->feature_reports)) oom = true;
    else d->feature_reports.emplace(report_id, std::move(rep));
    pthread_mutex_unlock(&g_rim_lock);

    tt_object_release(o);
    if (oom) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * Group 3: Delegated Input, Handwriting, Inertia, InputSpace, MIT, Cursor &
 * DManip (18 exports)
 * ============================================================================ */

static WINAPI BOOL tt_GetExtendedPointerDeviceProperty(HANDLE hDevice, void *pProperty)
{
    if (!pProperty) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    EXT_PTR_PROP_ prop = {};
    if (!tt_probe_write(pProperty, sizeof(EXT_PTR_PROP_)) || !tt_peek_copy(&prop, pProperty, sizeof prop)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }

    bool found = false;
    pthread_mutex_lock(&g_rim_lock);
    ExtPropKey key{ (uintptr_t)hDevice, prop.dwPropertyId };
    auto it = g_ext_dev_props.find(key);
    if (it != g_ext_dev_props.end() && it->second.size() >= sizeof(EXT_PTR_PROP_)) {
        memcpy(&prop, it->second.data(), sizeof prop);
        found = true;
    }
    pthread_mutex_unlock(&g_rim_lock);

    if (!found) {
        prop.dwValue = 0u;
    }
    if (!tt_poke_copy(pProperty, &prop, sizeof prop)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetInputLocaleInfo(HANDLE hkl, WCHAR *pwszLayoutName)
{
    if (!pwszLayoutName) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr size_t KL_LEN = 9u; /* 8 hex digits + NUL (KL_NAMELENGTH) */
    if (!tt_probe_write(pwszLayoutName, KL_LEN * sizeof(WCHAR))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!hkl) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR out[KL_LEN] = {};
    if (!tt_kbd_name(hkl, out)) {
        uint32_t id = (uint32_t)(uintptr_t)hkl;
        if (id == 0) id = 0x00000409u;
        if ((id >> 16) == (id & 0xFFFFu)) id &= 0xFFFFu;
        static const char hex[] = "0123456789ABCDEF";
        for (int i = 0; i < 8; i++) {
            out[i] = (WCHAR)hex[(id >> (28 - i * 4)) & 0xFu];
        }
        out[8] = 0;
    }
    if (!tt_poke_copy(pwszLayoutName, out, sizeof out)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_HandleDelegatedInput(HANDLE hInput, DWORD dwFlags)
{
    if (!hInput || (dwFlags & ~0xFFFFu)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_window *w = tt_window_get((HWND)hInput);
    if (w) {
        pthread_mutex_lock(&g_rim_lock);
        prune_dead_windows_locked();
        auto it = g_delegated_windows.find(w);
        if (it == g_delegated_windows.end()) {
            if (!tt::try_hash_insert_probe(g_delegated_windows)) {
                pthread_mutex_unlock(&g_rim_lock);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_delegated_windows.emplace(w, dwFlags);
        } else {
            it->second = dwFlags;
        }
        pthread_mutex_unlock(&g_rim_lock);
        return TRUE;
    }
    tt_object *rim_o = get_custom_obj(hInput, TT_RIM_REG_KIND_);
    if (rim_o) {
        tt_object_release(rim_o);
        return TRUE;
    }
    tt_object *inj_o = get_custom_obj(hInput, TT_INJ_DEV_KIND_);
    if (inj_o) {
        tt_object_release(inj_o);
        return TRUE;
    }
    tt_set_last_error(U32_ERR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI BOOL tt_InitDManipHook(void)
{
    __atomic_store_n(&g_dmanip_initialized, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_RegisterDManipHook(void)
{
    __atomic_store_n(&g_dmanip_initialized, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_dmanip_registered, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_InputSpaceRegionFromPoint(
    LONG x,
    LONG y,
    DWORD dwInputSpaceId,
    DWORD dwFlags,
    RECT *pRegionRect)
{
    (void)dwInputSpaceId;
    if (!pRegionRect || (dwFlags & ~0xFFFFu)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pRegionRect, sizeof(RECT))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    RECT found = tt_user32::monitor_rect(0);
    int mon_count = tt_wl_monitor_count();
    for (int i = 0; i < mon_count; i++) {
        RECT r = tt_user32::monitor_rect(i);
        if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) {
            found = r;
            break;
        }
    }
    if (!tt_poke_copy(pRegionRect, &found, sizeof found)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static bool verify_mit_event_identity(HANDLE h, tt_object *expected_ref)
{
    bool ok = false;
    if (h && expected_ref) {
        tt_object *live = tt_handle_get(h, TT_OBJ_EVENT);
        ok = (live != nullptr && live == expected_ref);
        if (live) tt_object_release(live);
    }
    if (expected_ref) tt_object_release(expected_ref);
    return ok;
}

static WINAPI HANDLE tt_MITGetCursorUpdateHandle(void)
{
    /* Fast path: check cached handle against pinned tt_object* identity (immune to slot reuse) */
    HANDLE seen_h = nullptr;
    tt_object *seen_raw = nullptr;
    tt_object *seen_ref = nullptr;
    pthread_mutex_lock(&g_rim_lock);
    seen_h = g_mit_cursor_event;
    seen_raw = g_mit_cursor_obj;
    if (seen_raw) {
        __atomic_add_fetch(&seen_raw->refs, 1, __ATOMIC_RELAXED);
        seen_ref = seen_raw;
    }
    pthread_mutex_unlock(&g_rim_lock);

    if (verify_mit_event_identity(seen_h, seen_ref)) return seen_h;

    typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, const WCHAR *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *slot = nullptr, *cslot = nullptr;
    auto pCe = cached_fn<ce_t>(&slot, "kernel32", "CreateEventW");
    auto pCh = cached_fn<ch_t>(&cslot, "kernel32", "CloseHandle");
    if (!pCe) return nullptr;

    HANDLE fresh = pCe(nullptr, TRUE, FALSE, nullptr);
    if (!fresh) return nullptr;
    tt_object *fresh_obj = tt_handle_get(fresh, TT_OBJ_EVENT);
    if (!fresh_obj) {
        if (pCh) pCh(fresh);
        return nullptr;
    }

    for (int attempt = 0; attempt < 4; attempt++) {
        HANDLE cand_h = nullptr;
        tt_object *cand_raw = nullptr;
        tt_object *cand_ref = nullptr;
        tt_object *old_to_release = nullptr;
        bool installed = false;

        pthread_mutex_lock(&g_rim_lock);
        if (g_mit_cursor_event == seen_h && g_mit_cursor_obj == seen_raw) {
            old_to_release = g_mit_cursor_obj;
            g_mit_cursor_event = fresh;
            g_mit_cursor_obj = fresh_obj;
            installed = true;
        } else {
            cand_h = g_mit_cursor_event;
            cand_raw = g_mit_cursor_obj;
            if (cand_raw) {
                __atomic_add_fetch(&cand_raw->refs, 1, __ATOMIC_RELAXED);
                cand_ref = cand_raw;
            }
        }
        pthread_mutex_unlock(&g_rim_lock);

        if (installed) {
            if (old_to_release) tt_object_release(old_to_release);
            return fresh;
        }
        if (verify_mit_event_identity(cand_h, cand_ref)) {
            tt_object_release(fresh_obj);
            if (pCh) pCh(fresh);
            return cand_h;
        }
        /* The concurrent replacement was already closed; retry installing fresh. */
        seen_h = cand_h;
        seen_raw = cand_raw;
    }

    /* Final fallback install */
    tt_object *old_to_release = nullptr;
    pthread_mutex_lock(&g_rim_lock);
    old_to_release = g_mit_cursor_obj;
    g_mit_cursor_event = fresh;
    g_mit_cursor_obj = fresh_obj;
    pthread_mutex_unlock(&g_rim_lock);
    if (old_to_release) tt_object_release(old_to_release);
    return fresh;
}

static WINAPI BOOL tt_MITSetLastInputRecipient(HWND hwnd)
{
    if (!hwnd) {
        pthread_mutex_lock(&g_rim_lock);
        g_mit_last_recipient = nullptr;
        pthread_mutex_unlock(&g_rim_lock);
        return TRUE;
    }
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    g_mit_last_recipient = w;
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_ReportInertia(
    HWND hwnd,
    UINT32 pointerId,
    DWORD dwFlags,
    const void *pInertiaData,
    DWORD cbInertiaData)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwFlags & ~0xFFFFu) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::TryBuf payload;
    if (cbInertiaData > 0) {
        if (!pInertiaData) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(pInertiaData, cbInertiaData)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        if (!rim_peek_buf(payload, pInertiaData, cbInertiaData)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    InertiaState st;
    st.pointer_id = pointerId;
    st.flags = dwFlags;
    st.timestamp_100ns = tt_qpc_fast_100ns();
    st.payload = std::move(payload);

    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    auto it = g_window_inertia.find(w);
    if (it != g_window_inertia.end()) {
        it->second = std::move(st);
    } else {
        if (!tt::try_hash_insert_probe(g_window_inertia)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_window_inertia.emplace(w, std::move(st));
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

/* Win11 26100 user32!#2695 ReportPointerDeviceInertia (@8 = 2 args). */
static WINAPI BOOL tt_ReportPointerDeviceInertia(
    HANDLE hDevice,
    UINT32 pointerId)
{
    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }

    InertiaState st;
    st.pointer_id = pointerId;
    st.flags = 0u;
    st.timestamp_100ns = tt_qpc_fast_100ns();

    pthread_mutex_lock(&g_rim_lock);
    auto it = g_dev_inertia.find((uintptr_t)hDevice);
    if (it != g_dev_inertia.end()) {
        it->second = std::move(st);
    } else {
        if (!tt::try_hash_insert_probe(g_dev_inertia)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_dev_inertia.emplace((uintptr_t)hDevice, std::move(st));
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_SetCursorContents(HCURSOR hCurDst, HCURSOR hCurSrc)
{
    if (!is_valid_cursor_handle(hCurDst) || !is_valid_cursor_handle(hCurSrc)) {
        tt_set_last_error(U32_ERR_INVALID_CURSOR_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_rim_lock);
    auto it = g_cursor_contents.find((uintptr_t)hCurDst);
    if (it != g_cursor_contents.end()) {
        it->second = hCurSrc;
    } else {
        if (!tt::try_hash_insert_probe(g_cursor_contents)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_cursor_contents.emplace((uintptr_t)hCurDst, hCurSrc);
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_SetPointerDeviceInputSpace(HANDLE hDevice, DWORD dwInputSpaceId, DWORD dwFlags)
{
    if (dwFlags & ~0xFFFFu) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ResolvedDevInfo dev = resolve_device_info(hDevice);
    if (!dev.valid) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }

    pthread_mutex_lock(&g_rim_lock);
    auto is_it = g_dev_input_spaces.find((uintptr_t)hDevice);
    if (is_it != g_dev_input_spaces.end()) {
        is_it->second = { dwInputSpaceId, dwFlags };
    } else {
        if (!tt::try_hash_insert_probe(g_dev_input_spaces)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_dev_input_spaces.emplace((uintptr_t)hDevice, InputSpaceBinding{ dwInputSpaceId, dwFlags });
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_SetThreadInputBlocked(DWORD dwThreadId, BOOL bBlocked)
{
    uint64_t ser = find_live_thread_serial(dwThreadId);
    if (ser == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&g_rim_lock);
    if (bBlocked) {
        auto it = g_thread_input_blocked.find(ser);
        if (it != g_thread_input_blocked.end()) {
            it->second = true;
        } else {
            if (!tt::try_hash_insert_probe(g_thread_input_blocked)) {
                pthread_mutex_unlock(&g_rim_lock);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_thread_input_blocked.emplace(ser, true);
        }
    } else {
        g_thread_input_blocked.erase(ser);
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_ShellHandwritingDelegateInput(HWND hwnd, DWORD dwTargetThreadId, DWORD dwFlags)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwFlags & ~0xFFFFu) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD eff_tid = dwTargetThreadId ? dwTargetThreadId : current_tid();
    if (dwTargetThreadId != 0 && find_live_thread_serial(dwTargetThreadId) == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    auto it = g_handwriting_delegations.find(w);
    if (it == g_handwriting_delegations.end()) {
        if (!tt::try_hash_insert_probe(g_handwriting_delegations)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_handwriting_delegations.emplace(w, HandwritingDelegation{ eff_tid, dwFlags, 0u });
    } else {
        it->second = { eff_tid, dwFlags, 0u };
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

static WINAPI BOOL tt_ShellHandwritingUndelegateInput(HWND hwnd, DWORD dwFlags)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwFlags & ~0xFFFFu) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    size_t erased = g_handwriting_delegations.erase(w);
    pthread_mutex_unlock(&g_rim_lock);
    if (!erased) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ShellHandwritingHandleDelegatedInput(HWND hwnd, const void *pInputInfo)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (pInputInfo && !tt_probe_read(pInputInfo, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    bool active = false;
    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    auto it = g_handwriting_delegations.find(w);
    if (it != g_handwriting_delegations.end()) {
        it->second.handled_count++;
        active = true;
    }
    pthread_mutex_unlock(&g_rim_lock);
    if (!active) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ShowSystemCursor(BOOL bShow)
{
    uint32_t want_hidden = bShow ? 0u : 1u;
    uint32_t prev_hidden = __atomic_exchange_n(&tt_user32_system_cursor_hidden, want_hidden, __ATOMIC_ACQ_REL);
    if (prev_hidden != want_hidden)
        tt_set_cursor_internal(tt_user32::current_cursor, true);
    return TRUE;
}

static WINAPI BOOL tt_UpdateWindowInputSinkHints(HWND hwnd, const void *pHints)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pHints) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    WINDOW_INPUT_SINK_HINTS_ hints = {};
    if (!tt_probe_peek_copy(&hints, pHints, sizeof hints)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    pthread_mutex_lock(&g_rim_lock);
    prune_dead_windows_locked();
    auto it = g_window_input_sink_hints.find(w);
    if (it != g_window_input_sink_hints.end()) {
        it->second = hints;
    } else {
        if (!tt::try_hash_insert_probe(g_window_input_sink_hints)) {
            pthread_mutex_unlock(&g_rim_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_window_input_sink_hints.emplace(w, hints);
    }
    pthread_mutex_unlock(&g_rim_lock);
    return TRUE;
}

} /* anonymous namespace */

TT_EXPORTS("user32", user32_rim_inject_ext,
    /* Raw Input Manager (RIM*, 23) */
    TT_X(RIMAddInputObserver),
    TT_X(RIMAreSiblingDevices),
    TT_X(RIMDeviceIoControl),
    TT_X(RIMFreeInputBuffer),
    TT_X(RIMGetDevicePreparsedData),
    TT_X(RIMGetDevicePreparsedDataLockfree),
    TT_X(RIMGetDeviceProperties),
    TT_X(RIMGetDevicePropertiesLockfree),
    TT_X(RIMGetPhysicalDeviceRect),
    TT_X(RIMGetSourceProcessId),
    TT_X(RIMObserveNextInput),
    TT_X(RIMOnAsyncPnpWorkNotification),
    TT_X(RIMOnPnpNotification),
    TT_X(RIMOnTimerNotification),
    TT_X(RIMQueryDevicePath),
    TT_X(RIMReadInput),
    TT_X(RIMRegisterForInput),
    TT_X(RIMRegisterForInputEx),
    TT_X(RIMRemoveInputObserver),
    TT_X(RIMSetExtendedDeviceProperty),
    TT_X(RIMSetTestModeStatus),
    TT_X(RIMUnregisterForInput),
    TT_X(RIMUpdateInputObserverRegistration),
    /* Synthetic Input Injection (11) */
    TT_X(InitializeGenericHidInjection),
    TT_X(InitializeInputDeviceInjection),
    TT_X(InitializePointerDeviceInjection),
    TT_X(InitializePointerDeviceInjectionEx),
    TT_X(InjectDeviceInput),
    TT_X(InjectGenericHidInput),
    TT_X(InjectKeyboardInput),
    TT_X(InjectMouseInput),
    TT_X(InjectPointerInput),
    TT_X(RemoveInjectionDevice),
    TT_X(SetFeatureReportResponse),
    /* Delegated Input, Handwriting, Inertia, InputSpace, MIT, Cursor & DManip (18) */
    TT_X(GetExtendedPointerDeviceProperty),
    TT_X(GetInputLocaleInfo),
    TT_X(HandleDelegatedInput),
    TT_X(InitDManipHook),
    TT_X(InputSpaceRegionFromPoint),
    TT_X(MITGetCursorUpdateHandle),
    TT_X(MITSetLastInputRecipient),
    TT_X(RegisterDManipHook),
    TT_X(ReportInertia),
    TT_X(ReportPointerDeviceInertia),
    TT_X(SetCursorContents),
    TT_X(SetPointerDeviceInputSpace),
    TT_X(SetThreadInputBlocked),
    TT_X(ShellHandwritingDelegateInput),
    TT_X(ShellHandwritingHandleDelegatedInput),
    TT_X(ShellHandwritingUndelegateInput),
    TT_X(ShowSystemCursor),
    TT_X(UpdateWindowInputSinkHints))
