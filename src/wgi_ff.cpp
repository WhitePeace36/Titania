/*
 * Windows.Gaming.Input.ForceFeedback on Titania's evdev force feedback (src/joystick.h, tt_joy_ff_*).
 *
 *  - ConstantForceEffect, RampForceEffect, PeriodicForceEffect, ConditionForceEffect: effect objects that keep
 *    their parameters in WGI units (vectors, gains 0..1, TimeSpans) and become one evdev ff_effect when loaded;
 *  - ForceFeedbackMotor (src/wgi.cpp hands one out per wheel or joystick with force feedback, never for
 *    gamepads: their rumble is Gamepad.Vibration, as on Windows): loads effects into device slots, master gain,
 *    pause/resume and enable/disable through FF_GAIN (devices without it: Pause stops the playing effects and
 *    Resume starts again those whose time is not over, from their beginning; TryDisable reports false), stop
 *    all, reset; the device gain is set to full when the motor is made and when it goes away;
 *  - the IAsyncOperation objects the motor returns complete before they are returned (the evdev upload is one
 *    ioctl); a Completed handler set later runs at once on the caller's thread, as for any completed operation.
 * Changing a loaded effect (parameters, gain, master gain) uploads it again into its slot, which the kernel
 * applies to a playing effect without restarting it. Effect state is tracked here: evdev reports no playback
 * status, so Running means started, not stopped and its time (delay + duration, times the repeat count) not
 * over. Locks: each motor's (its effect list, gains, pause and enable state) before each effect's (its
 * parameters and slot); both are held across the device call, so a wheel games update every frame never waits
 * for another device. An effect reads its motor's master gain and pause state atomically under its own lock: the
 * motor stays alive meanwhile, as it unloads its effects under their locks before it goes away.
 */
#include "winrt.h"
#include "joystick.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/locked_copy.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/try_alloc.h"
#include <math.h>
#include <unordered_map>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* interfaces Titania calls on application objects (the Completed handler) need external linkage */
typedef float FLOAT;
typedef int32_t INT32;

namespace tt_wgi_ff {
using tt::IInspectable;
struct IAsyncOpHandler : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *op, int status) = 0;
};

struct Vector3 { float X, Y, Z; };
struct alignas(8) TimeSpan { alignas(8) int64_t Duration; };   /* 100 ns units */
static_assert(sizeof(TimeSpan) == 8 && alignof(TimeSpan) == 8, "TimeSpan MSVC ABI");

struct IAsyncInfo : IInspectable {
    virtual HRESULT WINAPI get_Id(UINT32 *v) = 0;
    virtual HRESULT WINAPI get_Status(int *v) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *v) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Close() = 0;
};
/* IAsyncOperation<ForceFeedbackLoadEffectResult> and IAsyncOperation<boolean>: GetResults writes an INT32 or a BYTE */
struct IAsyncOp : IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOpHandler *h) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpHandler **h) = 0;
    virtual HRESULT WINAPI GetResults(void *v) = 0;
};
struct IForceFeedbackEffect : IInspectable {
    virtual HRESULT WINAPI get_Gain(DOUBLE *v) = 0;
    virtual HRESULT WINAPI put_Gain(DOUBLE v) = 0;
    virtual HRESULT WINAPI get_State(int *v) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
};
struct IConstantForceEffect : IInspectable {
    virtual HRESULT WINAPI SetParameters(Vector3 v, TimeSpan duration) = 0;
    virtual HRESULT WINAPI SetParametersWithEnvelope(Vector3 v, FLOAT attack_gain, FLOAT sustain_gain, FLOAT release_gain, TimeSpan delay,
                                                     TimeSpan attack, TimeSpan sustain, TimeSpan release, UINT32 repeat) = 0;
};
struct IRampForceEffect : IInspectable {
    virtual HRESULT WINAPI SetParameters(Vector3 start, Vector3 end, TimeSpan duration) = 0;
    virtual HRESULT WINAPI SetParametersWithEnvelope(Vector3 start, Vector3 end, FLOAT attack_gain, FLOAT sustain_gain, FLOAT release_gain,
                                                     TimeSpan delay, TimeSpan attack, TimeSpan sustain, TimeSpan release, UINT32 repeat) = 0;
};
struct IPeriodicForceEffect : IInspectable {
    virtual HRESULT WINAPI get_Kind(int *v) = 0;
    virtual HRESULT WINAPI SetParameters(Vector3 v, FLOAT frequency, FLOAT phase, FLOAT bias, TimeSpan duration) = 0;
    virtual HRESULT WINAPI SetParametersWithEnvelope(Vector3 v, FLOAT frequency, FLOAT phase, FLOAT bias, FLOAT attack_gain, FLOAT sustain_gain,
                                                     FLOAT release_gain, TimeSpan delay, TimeSpan attack, TimeSpan sustain, TimeSpan release, UINT32 repeat) = 0;
};
struct IConditionForceEffect : IInspectable {
    virtual HRESULT WINAPI get_Kind(int *v) = 0;
    virtual HRESULT WINAPI SetParameters(Vector3 direction, FLOAT positive_coeff, FLOAT negative_coeff, FLOAT max_positive, FLOAT max_negative,
                                         FLOAT deadzone, FLOAT bias) = 0;
};
struct IKindFactory : IInspectable {   /* IPeriodicForceEffectFactory, IConditionForceEffectFactory */
    virtual HRESULT WINAPI CreateInstance(int kind, IInspectable **v) = 0;
};
struct IForceFeedbackMotor : IInspectable {
    virtual HRESULT WINAPI get_AreEffectsPaused(BYTE *v) = 0;
    virtual HRESULT WINAPI get_MasterGain(DOUBLE *v) = 0;
    virtual HRESULT WINAPI put_MasterGain(DOUBLE v) = 0;
    virtual HRESULT WINAPI get_IsEnabled(BYTE *v) = 0;
    virtual HRESULT WINAPI get_SupportedAxes(int *v) = 0;
    virtual HRESULT WINAPI LoadEffectAsync(IInspectable *effect, IAsyncOp **op) = 0;
    virtual HRESULT WINAPI PauseAllEffects() = 0;
    virtual HRESULT WINAPI ResumeAllEffects() = 0;
    virtual HRESULT WINAPI StopAllEffects() = 0;
    virtual HRESULT WINAPI TryDisableAsync(IAsyncOp **op) = 0;
    virtual HRESULT WINAPI TryEnableAsync(IAsyncOp **op) = 0;
    virtual HRESULT WINAPI TryResetAsync(IAsyncOp **op) = 0;
    virtual HRESULT WINAPI TryUnloadEffectAsync(IInspectable *effect, IAsyncOp **op) = 0;
};
}
using namespace tt_wgi_ff;

namespace {

TT_GUID(IID_IAsyncInfo, 0x00000036, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAsyncOp_Bool, 0xCDB5EFB3, 0x5788, 0x509D, 0x9B, 0xE1, 0x71, 0xCC, 0xB8, 0xA3, 0x36, 0x2A);
TT_GUID(IID_IAsyncOp_LoadResult, 0x21F834FC, 0xE845, 0x5AB9, 0xBF, 0x85, 0x95, 0x34, 0xE2, 0x39, 0x77, 0x98);
TT_GUID(IID_IForceFeedbackEffect, 0xA17FBA0C, 0x2AE4, 0x48C2, 0x80, 0x63, 0xEA, 0xBD, 0x07, 0x77, 0xCB, 0x89);
TT_GUID(IID_IForceFeedbackMotor, 0x8D3D417C, 0xA5EA, 0x4516, 0x80, 0x26, 0x2B, 0x00, 0xF7, 0x4E, 0xF6, 0xE5);
TT_GUID(IID_IPeriodicForceEffect, 0x5C5138D7, 0xFC75, 0x4D52, 0x9A, 0x0A, 0xEF, 0xE4, 0xCA, 0xB5, 0xFE, 0x64);
TT_GUID(IID_IPeriodicForceEffectFactory, 0x6F62EB1A, 0x9851, 0x477B, 0xB3, 0x18, 0x35, 0xEC, 0xAA, 0x15, 0x07, 0x0F);
TT_GUID(IID_IConditionForceEffect, 0x32D1EA68, 0x3695, 0x4E69, 0x85, 0xC0, 0xCD, 0x19, 0x44, 0x18, 0x91, 0x40);
TT_GUID(IID_IConditionForceEffectFactory, 0x91A99264, 0x1810, 0x4EB6, 0xA7, 0x73, 0xBF, 0xD3, 0xB8, 0xCD, 0xDB, 0xAB);
TT_GUID(IID_IConstantForceEffect, 0x9BFA0140, 0xF3C7, 0x415C, 0xB0, 0x68, 0x0F, 0x06, 0x87, 0x34, 0xBC, 0xE0);
TT_GUID(IID_IRampForceEffect, 0xF1F81259, 0x1CA6, 0x4080, 0xB5, 0x6D, 0xB4, 0x3F, 0x33, 0x54, 0xD0, 0x52);

constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF, E_ILLEGAL_METHOD_CALL = (HRESULT)0x8000000E,
                  E_ILLEGAL_DELEGATE_ASSIGNMENT = (HRESULT)0x80000018,
                  E_DEVICE_NOT_CONNECTED = (HRESULT)0x8007048F;   /* HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED) */
enum { ST_COMPLETED = 1, ST_ERROR = 3 };                                  /* AsyncStatus */
enum { LOAD_SUCCEEDED = 0, LOAD_STORAGE_FULL = 1, LOAD_NOT_SUPPORTED = 2 };   /* ForceFeedbackLoadEffectResult */
enum { FX_STOPPED = 0, FX_RUNNING = 1, FX_PAUSED = 2 };                    /* ForceFeedbackEffectState */
enum Type { T_CONSTANT, T_RAMP, T_PERIODIC, T_CONDITION };

HRESULT class_name(const char16_t *n, HSTRING *out) { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER; return tt_hstring_create(n, out); }
HRESULT trust(int *t) { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; *t = 0; return S_OK; }
double clamp(double v, double lo, double hi) { return v != v ? 0 : v < lo ? lo : v > hi ? hi : v; }   /* NaN: 0 */

/* ------------------------------------------------------------------ completed async operations */

class AsyncOp final : public tt::Com<AsyncOp, IAsyncOp> {
    bool is_bool_, closed_ = false;
    int32_t value_;
    HRESULT error_;
    UINT32 id_;
    IAsyncOpHandler *handler_ = nullptr;
    bool handler_set_ = false;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    struct Info final : IAsyncInfo {
        AsyncOp *o_;
        explicit Info(AsyncOp *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o_->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *t) override { return o_->GetTrustLevel(t); }
        HRESULT WINAPI get_Id(UINT32 *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; if (o_->closed()) return E_ILLEGAL_METHOD_CALL; *v = o_->id_; return S_OK; }
        HRESULT WINAPI get_Status(int *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; if (o_->closed()) return E_ILLEGAL_METHOD_CALL; *v = o_->status(); return S_OK; }
        HRESULT WINAPI get_ErrorCode(HRESULT *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; if (o_->closed()) return E_ILLEGAL_METHOD_CALL; *v = o_->error_; return S_OK; }
        HRESULT WINAPI Cancel() override { return o_->closed() ? E_ILLEGAL_METHOD_CALL : S_OK; }   /* complete already: nothing to cancel */
        HRESULT WINAPI Close() override { __atomic_store_n(&o_->closed_, true, __ATOMIC_RELEASE); return S_OK; }
    } info_{ this };
    bool closed() const { return __atomic_load_n(&closed_, __ATOMIC_ACQUIRE); }   /* Close may run on another thread */
    int status() const { return error_ < 0 ? ST_ERROR : ST_COMPLETED; }
    const GUID &iid() const { return is_bool_ ? IID_IAsyncOp_Bool : IID_IAsyncOp_LoadResult; }
    LONG own_refs_ = 1;
public:
    AsyncOp(bool is_bool, int32_t value, HRESULT error) : is_bool_(is_bool), value_(value), error_(error)
    {
        static UINT32 next;
        id_ = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
    }
    static void release_handler_safe(void *p)
    {
        if (p && !tt_unwind_ending && tt_probe_com_slots(p, { 2 }, false)) {
            tt::AppCall ac;
            ((IAsyncOpHandler *)p)->Release();
        }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AsyncOp *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (IAsyncOpHandler *h = self->handler_) {
                self->handler_ = nullptr;
                release_handler_safe(h);
            }
            rearm.end();
        }
        delete self;
    }
    ~AsyncOp() { pthread_mutex_destroy(&lock_); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid_in, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid_in), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IAsyncInfo) iface = static_cast<IAsyncInfo *>(&info_);
        else if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == iid())
            iface = static_cast<IAsyncOp *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IAsyncOp *>(this));
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &iid(), &IID_IAsyncInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return class_name(is_bool_ ? u"Windows.Foundation.IAsyncOperation`1<Boolean>"
                                   : u"Windows.Foundation.IAsyncOperation`1<Windows.Gaming.Input.ForceFeedback.ForceFeedbackLoadEffectResult>", n);
    }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    /* a null handler is accepted and uses up the one assignment, as WRL's and C++/WinRT's operations do */
    HRESULT WINAPI put_Completed(IAsyncOpHandler *h) override
    {
        if (closed()) return E_ILLEGAL_METHOD_CALL;
        if (!h) {
            tt::SysvScopedLock l(lock_);
            if (closed()) return E_ILLEGAL_METHOD_CALL;
            if (handler_set_) return E_ILLEGAL_DELEGATE_ASSIGNMENT;   /* a handler can be set once */
            handler_set_ = true;
            return S_OK;
        }
        if (!tt_probe_com_slots(h, { 1, 2, 3 }, false)) return E_INVALIDARG;
        tt::SelfPin<AsyncOp> self_pin(this);
        tt::UnwindUndo undo_store((void *)nullptr, release_handler_safe);
        { tt::AppCall ac; h->AddRef(); }
        undo_store.held(h);
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (closed()) hr = E_ILLEGAL_METHOD_CALL;
            else if (handler_set_) hr = E_ILLEGAL_DELEGATE_ASSIGNMENT;
            else { handler_set_ = true; handler_ = h; undo_store.end(); }
        }
        if (hr != S_OK) {
            undo_store.end();
            release_handler_safe(h);
            return hr;
        }
        tt::UnwindUndo undo_call((void *)nullptr, release_handler_safe);
        { tt::AppCall ac; h->AddRef(); }
        undo_call.held(h);
        { tt::AppCall ac; h->Invoke(static_cast<IAsyncOp *>(this), status()); }
        undo_call.back();
        undo_call.end();
        release_handler_safe(h);
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpHandler **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(*h))) return E_POINTER;
        tt::SelfPin<AsyncOp> self_pin(this);
        IAsyncOpHandler *cur = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (closed()) return E_ILLEGAL_METHOD_CALL;
            cur = handler_;
        }
        if (cur && tt_probe_com_slots(cur, { 1, 2 }, false)) {
            tt::UnwindUndo undo_h((void *)nullptr, release_handler_safe);
            { tt::AppCall ac; cur->AddRef(); }
            undo_h.held(cur);
            if (!tt_poke(h, cur)) {
                undo_h.end();
                release_handler_safe(cur);
                return E_POINTER;
            }
            undo_h.end();
        } else {
            if (!tt_poke(h, (IAsyncOpHandler *)nullptr)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(void *v) override
    {
        if (closed()) return E_ILLEGAL_METHOD_CALL;
        if (error_ < 0) return error_;
        if (!v || !tt_mem_writable(v, is_bool_ ? sizeof(BYTE) : sizeof(INT32))) return E_POINTER;
        if (is_bool_) *(BYTE *)v = (BYTE)value_;
        else *(INT32 *)v = value_;
        return S_OK;
    }
};
WINAPI HRESULT complete(IAsyncOp **op, bool is_bool, int32_t value, HRESULT error = S_OK)
{
    if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
    AsyncOp *o = new (std::nothrow) AsyncOp(is_bool, value, error);
    if (!o) { *op = nullptr; return E_OUTOFMEMORY; }
    *op = o;
    return S_OK;
}

/* ------------------------------------------------------------------ effects */

class Motor;

/* WGI parameters of an effect, in WGI units */
struct Params {
    Vector3 v = {}, end = {};                     /* end: the ramp's end vector */
    double frequency = 0, phase = 0, bias = 0;
    double pos_coeff = 0, neg_coeff = 0, max_pos = 0, max_neg = 0, deadzone = 0;
    bool envelope = false;
    double attack_gain = 1, sustain_gain = 1, release_gain = 1;
    int64_t delay = 0, attack = 0, sustain = 0, release = 0;   /* 100 ns */
    UINT32 repeat = 1;
};

/* 100 ns to evdev milliseconds; longer than evdev's 32.767 s limit: until stopped (evdev length 0) */
uint16_t ms(int64_t t, bool *too_long = nullptr)
{
    int64_t m = t <= 0 ? 0 : t / 10000;
    if (m > 0x7FFF) { if (too_long) *too_long = true; return 0; }
    return (uint16_t)m;
}
int16_t level(double x) { return (int16_t)lround(clamp(x, -1, 1) * 0x7FFF); }
/* WGI condition coefficients are unbounded slopes: atan maps them onto -1..1 so steeper stays stronger */
double slope(double c) { return c != c ? 0 : atan(c) / M_PI_2; }
uint16_t ulevel(double x) { return (uint16_t)lround(clamp(x, 0, 1) * 0x7FFF); }
double length(Vector3 v) { double l = sqrt((double)v.X * v.X + (double)v.Y * v.Y + (double)v.Z * v.Z); return l != l ? 0 : l; }
/* the evdev direction (linux/input.h: 0 down, 0x4000 left, 0x8000 up, 0xC000 right) of a force that pushes along (x, y), +x
 * right and +y down. Half a turn from DirectInput's angle, which says where a force comes from (src/dinput.cpp ff_direction) */
uint16_t direction(double x, double y)
{
    double deg = atan2(x, -y) * 180 / M_PI;
    return (uint16_t)(fmod(deg + 180 + 360 * 4, 360) * 65536 / 360);
}

extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);
}

class Effect;
pthread_mutex_t effect_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, Effect *> live_effects;

class Effect final : public tt::Com<Effect, IForceFeedbackEffect> {
    LONG own_refs_ = 1;
public:
    const Type type;
    const int kind;            /* PeriodicForceEffectKind or ConditionForceEffectKind */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* the fields below; after the motor's lock */
    Params p;
    double gain = 1;
    /* loaded: the motor (which holds a reference to this effect) and the device slot */
    Motor *motor = nullptr;
    int slot = -1;
    bool playing = false;
    uint64_t started = 0;      /* 100 ns, QueryPerformanceCounter's clock */

    template <class I> struct Typed : I {
        Effect *o_;
        explicit Typed(Effect *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o_->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *t) override { return o_->GetTrustLevel(t); }
    };
    struct Constant final : Typed<IConstantForceEffect> {
        using Typed::Typed;
        HRESULT WINAPI SetParameters(Vector3 v, TimeSpan d) override
        {
            Params n; n.v = v; n.sustain = d.Duration;
            return o_->set(n);
        }
        HRESULT WINAPI SetParametersWithEnvelope(Vector3 v, FLOAT ag, FLOAT sg, FLOAT rg, TimeSpan delay, TimeSpan a, TimeSpan s, TimeSpan r, UINT32 rep) override
        {
            Params n; n.v = v;
            envelope(n, ag, sg, rg, delay, a, s, r, rep);
            return o_->set(n);
        }
    } constant{ this };
    struct Ramp final : Typed<IRampForceEffect> {
        using Typed::Typed;
        HRESULT WINAPI SetParameters(Vector3 a, Vector3 b, TimeSpan d) override
        {
            Params n; n.v = a; n.end = b; n.sustain = d.Duration;
            return o_->set(n);
        }
        HRESULT WINAPI SetParametersWithEnvelope(Vector3 a, Vector3 b, FLOAT ag, FLOAT sg, FLOAT rg, TimeSpan delay, TimeSpan at, TimeSpan s, TimeSpan r, UINT32 rep) override
        {
            Params n; n.v = a; n.end = b;
            envelope(n, ag, sg, rg, delay, at, s, r, rep);
            return o_->set(n);
        }
    } ramp{ this };
    struct Periodic final : Typed<IPeriodicForceEffect> {
        using Typed::Typed;
        HRESULT WINAPI get_Kind(int *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = o_->kind; return S_OK; }
        HRESULT WINAPI SetParameters(Vector3 v, FLOAT f, FLOAT ph, FLOAT b, TimeSpan d) override
        {
            Params n; n.v = v; n.frequency = f; n.phase = ph; n.bias = b; n.sustain = d.Duration;
            return o_->set(n);
        }
        HRESULT WINAPI SetParametersWithEnvelope(Vector3 v, FLOAT f, FLOAT ph, FLOAT b, FLOAT ag, FLOAT sg, FLOAT rg, TimeSpan delay, TimeSpan a,
                                                 TimeSpan s, TimeSpan r, UINT32 rep) override
        {
            Params n; n.v = v; n.frequency = f; n.phase = ph; n.bias = b;
            envelope(n, ag, sg, rg, delay, a, s, r, rep);
            return o_->set(n);
        }
    } periodic{ this };
    struct Condition final : Typed<IConditionForceEffect> {
        using Typed::Typed;
        HRESULT WINAPI get_Kind(int *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = o_->kind; return S_OK; }
        HRESULT WINAPI SetParameters(Vector3 dir, FLOAT pc, FLOAT nc, FLOAT mp, FLOAT mn, FLOAT dz, FLOAT b) override
        {
            Params n; n.v = dir; n.pos_coeff = pc; n.neg_coeff = nc; n.max_pos = mp; n.max_neg = mn; n.deadzone = dz; n.bias = b;
            return o_->set(n);
        }
    } condition{ this };

    static void envelope(Params &n, FLOAT ag, FLOAT sg, FLOAT rg, TimeSpan delay, TimeSpan a, TimeSpan s, TimeSpan r, UINT32 rep)
    {
        n.envelope = true;
        n.attack_gain = ag; n.sustain_gain = sg; n.release_gain = rg;
        n.delay = delay.Duration; n.attack = a.Duration; n.sustain = s.Duration; n.release = r.Duration;
        n.repeat = rep;
    }

    void *typed_ptr()
    {
        return type == T_CONSTANT ? (void *)static_cast<IConstantForceEffect *>(&constant)
             : type == T_RAMP ? (void *)static_cast<IRampForceEffect *>(&ramp)
             : type == T_PERIODIC ? (void *)static_cast<IPeriodicForceEffect *>(&periodic)
             : (void *)static_cast<IConditionForceEffect *>(&condition);
    }

    bool registered_ = false;
    Effect(Type t, int k) : type(t), kind(k) {}
    bool register_live()
    {
        tt::SysvScopedLock l(effect_live_lock);
        void *k0 = static_cast<IInspectable *>(this), *k1 = typed_ptr();
        if (!tt::try_hash_insert_probe(live_effects)) return false;
        live_effects[k0] = this;
        if (k1 != k0) {
            if (!tt::try_hash_insert_probe(live_effects)) { live_effects.erase(k0); return false; }
            live_effects[k1] = this;
        }
        registered_ = true;
        return true;
    }
    void unreg()
    {
        if (!registered_) return;
        tt::SysvScopedLock l(effect_live_lock);
        live_effects.erase(static_cast<IInspectable *>(this));
        live_effects.erase(typed_ptr());
        registered_ = false;
    }
    ~Effect()
    {
        unreg();
        pthread_mutex_destroy(&lock);
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(unreg(); delete this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == typed_iid()) iface = typed_ptr();
        else if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IForceFeedbackEffect)
            iface = static_cast<IForceFeedbackEffect *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IForceFeedbackEffect *>(this));
    }
    const GUID &typed_iid() const
    {
        return type == T_CONSTANT ? IID_IConstantForceEffect : type == T_RAMP ? IID_IRampForceEffect
             : type == T_PERIODIC ? IID_IPeriodicForceEffect : IID_IConditionForceEffect;
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IForceFeedbackEffect, &typed_iid() }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        static const char16_t *const names[] = { u"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", u"Windows.Gaming.Input.ForceFeedback.RampForceEffect",
                                                 u"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect", u"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect" };
        return class_name(names[type], n);
    }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }

    /* evdev's form of the effect at a motor's master gain */
    void build(struct ff_effect *fe, double master) const;
    /* the playing time of one repetition in 100 ns (attack, sustain, release) */
    int64_t play_len() const
    {
        if (!p.envelope) return p.sustain > 0 ? p.sustain : 0;
        uint64_t a = p.attack > 0 ? (uint64_t)p.attack : 0;
        uint64_t s = p.sustain > 0 ? (uint64_t)p.sustain : 0;
        uint64_t r = p.release > 0 ? (uint64_t)p.release : 0;
        uint64_t lim = (uint64_t)INT64_MAX;
        uint64_t sum = a > lim - s ? lim : a + s;
        sum = sum > lim - r ? lim : sum + r;
        return (int64_t)sum;
    }
    /* evdev's start delay: at most its 32.767 s */
    uint16_t delay_ms() const { bool l = false; uint16_t d = ms(p.delay, &l); return l ? 0x7FFF : d; }
    /* total playing time of one start in 100 ns, as evdev plays it; 0: until stopped */
    uint64_t total() const
    {
        bool inf = type == T_CONDITION;
        uint16_t len = ms(play_len(), &inf);
        if (inf) return 0;
        return ((uint64_t)delay_ms() + (len ? len : 1)) * 10000 * (p.repeat ? p.repeat : 1);
    }
    /* evdev's play count of one start: conditions play until stopped */
    int count() const { return type == T_CONDITION || !p.repeat ? 1 : (int)(p.repeat > 0x7FFFFFFF ? 0x7FFFFFFF : p.repeat); }
    uint64_t paused_at = 0;   /* 100 ns QPC timestamp when paused, 0 when running/stopped (under lock) */
    bool over_at(uint64_t now) const { uint64_t t = total(); return t && now >= started && now - started >= t; }
    bool over() const { return over_at(tt_qpc_fast_100ns()); }   /* the last start's time is up */
    WINAPI HRESULT upload_locked();   /* a loaded effect's new parameters into its slot */
    HRESULT set(const Params &n) { tt::SysvScopedLock l(lock); p = n; return upload_locked(); }

    HRESULT WINAPI get_Gain(DOUBLE *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = tt::locked_copy(lock, gain); return S_OK; }
    HRESULT WINAPI put_Gain(DOUBLE v) override { tt::SysvScopedLock l(lock); gain = clamp(v, 0, 1); return upload_locked(); }
    HRESULT WINAPI get_State(int *v) override;
    HRESULT WINAPI Start() override;
    HRESULT WINAPI Stop() override;
};

void Effect::build(struct ff_effect *fe, double master) const
{
    memset(fe, 0, sizeof *fe);
    fe->id = (int16_t)slot;
    double g = gain * master;
    double mag = length(p.v);
    double ux = mag > 0 ? p.v.X / mag : 1, uy = mag > 0 ? p.v.Y / mag : 0;
    fe->direction = direction(ux, uy);
    if (type == T_CONDITION) {
        static const uint16_t types[] = { FF_SPRING, FF_DAMPER, FF_INERTIA, FF_FRICTION };
        fe->type = types[kind];
        /* per axis: the direction's component scales the response (zero vector: X only) */
        const double comp[2] = { ux, uy };
        for (int i = 0; i < 2; i++) {
            auto &c = fe->u.condition[i];
            c.right_coeff = level(slope(p.pos_coeff) * comp[i] * g);
            c.left_coeff = level(slope(p.neg_coeff) * comp[i] * g);
            c.right_saturation = (uint16_t)lround(clamp(p.max_pos, 0, 1) * g * 0xFFFF);
            c.left_saturation = (uint16_t)lround(clamp(p.max_neg, 0, 1) * g * 0xFFFF);
            c.deadband = (uint16_t)lround(clamp(p.deadzone, 0, 1) * 0xFFFF);
            c.center = level(p.bias);
        }
        return;   /* conditions last until stopped */
    }
    fe->replay.delay = delay_ms();
    bool forever = false;
    fe->replay.length = ms(play_len(), &forever);
    if (!fe->replay.length && !forever) fe->replay.length = 1;   /* shorter than 1 ms: evdev's 0 would mean forever */
    double m = (p.envelope ? clamp(p.sustain_gain, 0, 1) : 1) * g;
    struct ff_envelope env = {};
    if (p.envelope) {
        env.attack_length = ms(p.attack); env.attack_level = ulevel(clamp(p.attack_gain, 0, 1) * clamp(mag, 0, 1) * g);
        env.fade_length = ms(p.release); env.fade_level = ulevel(clamp(p.release_gain, 0, 1) * clamp(mag, 0, 1) * g);
    }
    switch (type) {
    case T_CONSTANT:
        fe->type = FF_CONSTANT;
        fe->u.constant.level = level(clamp(mag, 0, 1) * m);
        fe->u.constant.envelope = env;
        break;
    case T_RAMP: {
        /* one direction (the start vector's, else the end's); both levels along it */
        double em = length(p.end);
        if (mag <= 0 && em > 0) { ux = p.end.X / em; uy = p.end.Y / em; fe->direction = direction(ux, uy); }
        fe->type = FF_RAMP;
        fe->u.ramp.start_level = level((p.v.X * ux + p.v.Y * uy) * m);
        fe->u.ramp.end_level = level((p.end.X * ux + p.end.Y * uy) * m);
        fe->u.ramp.envelope = env;
        break;
    }
    default: {   /* T_PERIODIC */
        static const uint16_t waves[] = { FF_SQUARE, FF_SINE, FF_TRIANGLE, FF_SAW_UP, FF_SAW_DOWN };
        fe->type = FF_PERIODIC;
        fe->u.periodic.waveform = waves[kind];
        double period = p.frequency > 0 ? 1000 / p.frequency : 0;
        fe->u.periodic.period = (uint16_t)lround(clamp(period, 0, 0x7FFF));
        double ph = clamp(p.phase, -1e9, 1e9);
        ph -= floor(ph);   /* the fraction of a cycle; evdev's phase is in 1/0x10000 cycles, not in ms */
        fe->u.periodic.phase = (uint16_t)(lround(ph * 0x10000) & 0xFFFF);
        fe->u.periodic.magnitude = level(clamp(mag, 0, 1) * m);
        fe->u.periodic.offset = level(clamp(p.bias, -1, 1) * g);
        fe->u.periodic.envelope = env;
        break;
    }
    }
}

/* ------------------------------------------------------------------ the motor */

class Motor final : public tt::Com<Motor, IForceFeedbackMotor> {
public:
    const uint32_t joy;
    const int axes;                   /* ForceFeedbackEffectAxes */
    uint8_t ff_bits[FF_CNT / 8 + 1];
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* the fields below; before the effects' locks */
    std::vector<Effect *> loaded;     /* referenced */
    alignas(8) double master = 1;                /* master and paused: written atomically, loaded effects read them */
    alignas(8) uint64_t paused_at = 0;           /* 100 ns QPC timestamp when PauseAllEffects ran */
    bool paused = false, enabled = true;

    Motor(uint32_t id, const tt_joy_info &j, bool wheel) : joy(id), axes(wheel || !j.abs[ABS_Y].present ? 1 : 3)
    {
        memcpy(ff_bits, j.ff_bits, sizeof ff_bits);
        /* a new motor is at full gain: an earlier process that exited paused or disabled left the device's at 0 */
        if (has_gain()) tt_joy_ff_set(joy, FF_GAIN, 0xFFFF);
    }
    ~Motor()
    {
        std::vector<Effect *> drop;
        {
            tt::SysvScopedLock l(lock);
            for (Effect *e : loaded) unload(e);
            drop.swap(loaded);
            if (has_gain() && (paused || !enabled)) tt_joy_ff_set(joy, FF_GAIN, 0xFFFF);   /* the device gain outlives us */
        }
        for (Effect *e : drop) e->Release();
        pthread_mutex_destroy(&lock);
    }
    void set_master(double v) { __atomic_store(&master, &v, __ATOMIC_RELAXED); }
    void set_paused(bool v) { __atomic_store_n(&paused, v, __ATOMIC_RELEASE); }
    void set_paused_at(uint64_t v) { __atomic_store(&paused_at, &v, __ATOMIC_RELEASE); }
    double master_now() { double v; __atomic_load(&master, &v, __ATOMIC_RELAXED); return v; }
    bool paused_now() { return __atomic_load_n(&paused, __ATOMIC_ACQUIRE); }
    uint64_t paused_at_now() { uint64_t v; __atomic_load(&paused_at, &v, __ATOMIC_ACQUIRE); return v; }
    void unload(Effect *e)   /* lock held */
    {
        tt::SysvScopedLock l(e->lock);
        tt_joy_ff_play(joy, e->slot, 0);
        tt_joy_ff_erase(joy, e->slot);
        e->motor = nullptr; e->slot = -1; e->playing = false; e->paused_at = 0;
    }
    bool supports(const Effect *e) const
    {
        static const int cond[] = { FF_SPRING, FF_DAMPER, FF_INERTIA, FF_FRICTION }, waves[] = { FF_SQUARE, FF_SINE, FF_TRIANGLE, FF_SAW_UP, FF_SAW_DOWN };
        switch (e->type) {
        case T_CONSTANT: return tt_joy_bit(ff_bits, FF_CONSTANT);
        case T_RAMP: return tt_joy_bit(ff_bits, FF_RAMP);
        case T_PERIODIC: return tt_joy_bit(ff_bits, FF_PERIODIC) && tt_joy_bit(ff_bits, waves[e->kind]);
        default: return tt_joy_bit(ff_bits, cond[e->kind]);
        }
    }
    bool has_gain() const { return tt_joy_bit(ff_bits, FF_GAIN); }
    int device_gain_locked() { return tt_joy_ff_set(joy, FF_GAIN, paused || !enabled ? 0 : 0xFFFF); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IForceFeedbackMotor }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IForceFeedbackMotor }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.ForceFeedback.ForceFeedbackMotor", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_AreEffectsPaused(BYTE *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = tt::locked_copy(lock, paused); return S_OK; }
    HRESULT WINAPI get_MasterGain(DOUBLE *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = tt::locked_copy(lock, master); return S_OK; }
    HRESULT WINAPI put_MasterGain(DOUBLE v) override
    {
        tt::SysvScopedLock l(lock);
        set_master(clamp(v, 0, 1));   /* applied to the effects' levels: works on devices without FF_GAIN */
        HRESULT hr = S_OK;
        for (Effect *e : loaded) { tt::SysvScopedLock el(e->lock); HRESULT r = e->upload_locked(); if (r < 0) hr = r; }
        return hr;
    }
    HRESULT WINAPI get_IsEnabled(BYTE *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = tt::locked_copy(lock, enabled); return S_OK; }
    HRESULT WINAPI get_SupportedAxes(int *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = axes; return S_OK; }
    static Effect *acquire_own(IInspectable *fx)
    {
        if (!fx) return nullptr;
        tt::SysvScopedLock l(effect_live_lock);
        auto it = live_effects.find(fx);
        if (it == live_effects.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }

    HRESULT WINAPI LoadEffectAsync(IInspectable *fx, IAsyncOp **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        Effect *e = acquire_own(fx);
        if (!e) return E_INVALIDARG;
        bool release_e = true;
        HRESULT hr = S_OK;
        bool async_result = false;
        int32_t status = LOAD_SUCCEEDED;
        HRESULT async_err = S_OK;
        {
            tt::SysvScopedLock l(lock);
            tt::SysvScopedLock el(e->lock);
            /* loaded on another motor: Windows' code for this is undocumented and unobserved here; E_INVALIDARG as for a bad effect */
            if (e->motor && e->motor != this) {
                hr = E_INVALIDARG;
            } else if (e->motor) {
                /* loaded here already: succeeds without a second slot (its parameters are on the device since each set) */
                async_result = true; status = LOAD_SUCCEEDED;
            } else if (!supports(e)) {
                async_result = true; status = LOAD_NOT_SUPPORTED;
            } else if (!tt::try_vec_grow(loaded, loaded.size() + 1)) {
                hr = E_OUTOFMEMORY;
            } else {
                struct ff_effect fe;
                e->slot = -1;
                e->build(&fe, master);
                int r = tt_joy_ff_upload(joy, &fe);
                if (r < 0) {
                    async_result = true;
                    if (r == -ENOSPC) status = LOAD_STORAGE_FULL;
                    else if (r == -EINVAL || r == -EOPNOTSUPP) status = LOAD_NOT_SUPPORTED;
                    else { status = 0; async_err = (r == -ENODEV ? E_DEVICE_NOT_CONNECTED : E_FAIL); }
                } else {
                    e->motor = this; e->slot = r; e->playing = false;
                    loaded.push_back(e);   /* keeps the reference */
                    release_e = false;
                    async_result = true; status = LOAD_SUCCEEDED;
                }
            }
        }
        if (release_e) e->Release();
        return async_result ? complete(op, false, status, async_err) : hr;
    }
    HRESULT pause(bool on)
    {
        tt::SysvScopedLock l(lock);
        if (on == paused) {
            if (has_gain() && device_gain_locked() < 0) return E_DEVICE_NOT_CONNECTED;
            return S_OK;
        }
        if (has_gain() && tt_joy_ff_set(joy, FF_GAIN, (on || !enabled) ? 0 : 0xFFFF) < 0)
            return E_DEVICE_NOT_CONNECTED;
        uint64_t now = tt_qpc_fast_100ns();
        if (on) {
            set_paused_at(now);
            set_paused(true);
            for (Effect *e : loaded) {
                tt::SysvScopedLock el(e->lock);
                if (!e->playing) continue;
                if (e->over_at(now)) { e->playing = false; e->paused_at = 0; continue; }
                e->paused_at = now;
                if (!has_gain()) tt_joy_ff_play(joy, e->slot, 0);
            }
            return S_OK;
        }
        set_paused(false);
        set_paused_at(0);
        for (Effect *e : loaded) {
            tt::SysvScopedLock el(e->lock);
            uint64_t pat = e->paused_at;
            e->paused_at = 0;
            if (!e->playing || !pat) continue;
            if (now > pat) e->started += (now - pat);
            if (e->over_at(now)) { e->playing = false; continue; }
            if (!has_gain()) tt_joy_ff_play(joy, e->slot, e->count());
        }
        return S_OK;
    }
    HRESULT WINAPI PauseAllEffects() override { return pause(true); }
    HRESULT WINAPI ResumeAllEffects() override { return pause(false); }
    HRESULT WINAPI StopAllEffects() override
    {
        tt::ScopedLock l(lock);
        for (Effect *e : loaded) { tt::ScopedLock el(e->lock); tt_joy_ff_play(joy, e->slot, 0); e->playing = false; e->paused_at = 0; }
        return S_OK;
    }
    HRESULT enable(IAsyncOp **op, bool on)
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        bool ok = on;
        {
            tt::SysvScopedLock l(lock);
            if (has_gain()) {
                bool was = enabled;
                enabled = on;
                if (device_gain_locked() < 0) { enabled = was; ok = false; }
                else ok = true;
            }
        }
        return complete(op, true, ok);
    }
    HRESULT WINAPI TryDisableAsync(IAsyncOp **op) override { return enable(op, false); }
    HRESULT WINAPI TryEnableAsync(IAsyncOp **op) override { return enable(op, true); }
    /* stops and unloads every effect, back to full gain, enabled and not paused */
    HRESULT WINAPI TryResetAsync(IAsyncOp **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        std::vector<Effect *> drop;
        bool ok;
        {
            tt::SysvScopedLock l(lock);
            for (Effect *e : loaded) unload(e);
            drop.swap(loaded);
            set_master(1); set_paused(false); set_paused_at(0); enabled = true;
            ok = !has_gain() || device_gain_locked() >= 0;
        }
        for (Effect *e : drop) e->Release();
        return complete(op, true, ok);
    }
    HRESULT WINAPI TryUnloadEffectAsync(IInspectable *fx, IAsyncOp **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(*op))) return E_POINTER;
        *op = nullptr;
        Effect *e = acquire_own(fx);
        if (!e) return E_INVALIDARG;
        bool found = false;
        {
            tt::SysvScopedLock l(lock);
            for (size_t i = 0; i < loaded.size(); i++)
                if (loaded[i] == e) { unload(e); loaded.erase(loaded.begin() + (long)i); found = true; break; }
        }
        if (found) e->Release();   /* the motor's reference */
        e->Release();
        return complete(op, true, found);
    }
};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
static_assert(alignof(Motor) >= 8 && (offsetof(Motor, master) % 8) == 0 && (offsetof(Motor, paused_at) % 8) == 0, "Motor atomic fields 8-byte aligned");
#pragma GCC diagnostic pop

WINAPI HRESULT Effect::upload_locked()
{
    if (!motor) return S_OK;   /* parameters of an unloaded effect apply when it is loaded */
    struct ff_effect fe;
    build(&fe, motor->master_now());
    int r = tt_joy_ff_upload(motor->joy, &fe);
    return r >= 0 ? S_OK : r == -ENODEV ? E_DEVICE_NOT_CONNECTED : E_FAIL;
}
HRESULT WINAPI Effect::get_State(int *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    int st;
    {
        tt::ScopedLock l(lock);
        if (!motor || !playing) st = FX_STOPPED;
        else {
            uint64_t t = paused_at;
            if (t || motor->paused_now()) {
                if (!t) t = motor->paused_at_now();
                st = (t && over_at(t)) ? FX_STOPPED : FX_PAUSED;
            } else {
                st = over_at(tt_qpc_fast_100ns()) ? FX_STOPPED : FX_RUNNING;
            }
        }
    }
    *v = st;
    return S_OK;
}
HRESULT WINAPI Effect::Start()
{
    tt::ScopedLock l(lock);
    if (!motor) return E_UNEXPECTED_;   /* not loaded on a motor */
    bool p = motor->paused_now();
    /* paused without a device gain: it plays when the motor resumes */
    int r = p && !motor->has_gain() ? 0 : tt_joy_ff_play(motor->joy, slot, count());
    if (r < 0) return r == -ENODEV ? E_DEVICE_NOT_CONNECTED : E_FAIL;
    uint64_t now = tt_qpc_fast_100ns();
    playing = true;
    started = now;
    paused_at = p ? now : 0;
    return S_OK;
}
HRESULT WINAPI Effect::Stop()
{
    tt::ScopedLock l(lock);
    if (!motor) return E_UNEXPECTED_;
    int r = tt_joy_ff_play(motor->joy, slot, 0);
    playing = false;
    paused_at = 0;
    return r < 0 && r != -ENODEV ? E_FAIL : S_OK;   /* a device that is gone plays nothing */
}

/* ------------------------------------------------------------------ activation factories */

class EffectFactory final : public tt::IActivationFactory {
public:
    const Type type;
    struct Kinds final : IKindFactory {
        EffectFactory *o_;
        explicit Kinds(EffectFactory *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return 2; }
        ULONG WINAPI Release() override { return 1; }
        HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
        HRESULT WINAPI CreateInstance(int kind, IInspectable **v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            *v = nullptr;
            if (kind < 0 || kind > (o_->type == T_PERIODIC ? 4 : 3)) return E_INVALIDARG;
            auto *e = new (std::nothrow) Effect(o_->type, kind);
            if (!e || !e->register_live()) {
                if (e) e->Release();
                return E_OUTOFMEMORY;
            }
            if (!tt_poke(v, static_cast<IInspectable *>(static_cast<IForceFeedbackEffect *>(e)))) {
                e->Release();
                return E_POINTER;
            }
            return S_OK;
        }
    } kinds{ this };
    explicit EffectFactory(Type t) : type(t) {}
    const GUID *kind_iid() const { return type == T_PERIODIC ? &IID_IPeriodicForceEffectFactory : type == T_CONDITION ? &IID_IConditionForceEffectFactory : nullptr; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override   /* a static object: references do not matter */
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || (kind_iid() && g == IID_IAgileObject) || g == IID_IActivationFactory)
            iface = static_cast<tt::IActivationFactory *>(this);
        else if (kind_iid() && g == *kind_iid())
            iface = static_cast<IKindFactory *>(&kinds);
        else return E_NOINTERFACE;
        return tt_com_qi_publish(out, iface) ? S_OK : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override
    {
        return kind_iid() ? tt_winrt_iids(c, g, { &IID_IActivationFactory, kind_iid() }) : tt_winrt_iids(c, g, { &IID_IActivationFactory });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    /* constant and ramp effects have a default constructor; periodic and condition effects need their kind */
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (kind_iid()) return E_NOTIMPL;
        auto *e = new (std::nothrow) Effect(type, 0);
        if (!e || !e->register_live()) {
            if (e) e->Release();
            return E_OUTOFMEMORY;
        }
        if (!tt_poke(out, static_cast<IInspectable *>(static_cast<IForceFeedbackEffect *>(e)))) {
            e->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};
EffectFactory factories[] = { EffectFactory(T_CONSTANT), EffectFactory(T_RAMP), EffectFactory(T_PERIODIC), EffectFactory(T_CONDITION) };
template <int T> HRESULT get_factory(const GUID &iid, void **out) { return factories[T].QueryInterface(iid, out); }

} // namespace

/* src/wgi.cpp: the motor of a wheel or joystick whose driver plays evdev effects (null for none) */
tt::IInspectable *tt_wgi_ff_motor(uint32_t id, const tt_joy_info &j, bool wheel)
{
    if (j.ff_effects <= 0) return nullptr;
    static const int types[] = { FF_CONSTANT, FF_RAMP, FF_PERIODIC, FF_SPRING, FF_DAMPER, FF_INERTIA, FF_FRICTION };
    bool any = false;
    for (int t : types) any = any || tt_joy_bit(j.ff_bits, t);
    if (!any) return nullptr;   /* rumble only */
    return static_cast<IForceFeedbackMotor *>(new (std::nothrow) Motor(id, j, wheel));
}

TT_WINRT_CLASS(wgi_ff_constant, u"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", get_factory<T_CONSTANT>)
TT_WINRT_CLASS(wgi_ff_ramp, u"Windows.Gaming.Input.ForceFeedback.RampForceEffect", get_factory<T_RAMP>)
TT_WINRT_CLASS(wgi_ff_periodic, u"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect", get_factory<T_PERIODIC>)
TT_WINRT_CLASS(wgi_ff_condition, u"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect", get_factory<T_CONDITION>)
