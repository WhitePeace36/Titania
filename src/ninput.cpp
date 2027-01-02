/*
 * ninput.cpp: Windows Interaction Context API (ninput.dll).
 *
 * Implements all 23 MS-documented Interaction Context functions:
 *   CreateInteractionContext, DestroyInteractionContext,
 *   SetInteractionConfigurationInteractionContext, GetInteractionConfigurationInteractionContext,
 *   SetPropertyInteractionContext, GetPropertyInteractionContext,
 *   GetStateInteractionContext, RegisterOutputCallbackInteractionContext,
 *   AddPointerInteractionContext, RemovePointerInteractionContext,
 *   BufferPointerPacketsInteractionContext, ProcessBufferedPacketsInteractionContext,
 *   ProcessPointerFramesInteractionContext, ProcessInertiaInteractionContext,
 *   SetInertiaParameterInteractionContext, GetInertiaParameterInteractionContext,
 *   SetCrossSlideParametersInteractionContext, GetCrossSlideParameterInteractionContext,
 *   SetMouseWheelParameterInteractionContext, GetMouseWheelParameterInteractionContext,
 *   SetPivotInteractionContext, ResetInteractionContext, StopInteractionContext.
 *
 * Each HINTERACTIONCONTEXT is backed by a reference-counted state machine in a
 * thread-safe handle table. Output callbacks are always invoked outside all locks.
 */
#include "titania.h"
#include "com.h"
#include "user.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <float.h>
#include <math.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <algorithm>
#include <memory>
#include <unordered_map>
#include <vector>
#include <new>

namespace {

constexpr HRESULT S_OK_                  = (HRESULT)0x00000000;
constexpr HRESULT E_ILLEGAL_METHOD_CALL_ = (HRESULT)0x8000000E;
constexpr HRESULT E_POINTER_             = (HRESULT)0x80004003;
constexpr HRESULT E_HANDLE_              = (HRESULT)0x80070006;
constexpr HRESULT E_OUTOFMEMORY_         = (HRESULT)0x8007000E;
constexpr HRESULT E_INVALIDARG_          = (HRESULT)0x80070057;
constexpr HRESULT INPUT_E_PACKET_        = (HRESULT)0x80400003;

/* ---- Interaction Context constants (interactioncontext.h) ---- */

constexpr UINT32 INTERACTION_ID_NONE_          = 0x00000000u;
constexpr UINT32 INTERACTION_ID_MANIPULATION_  = 0x00000001u;
constexpr UINT32 INTERACTION_ID_TAP_           = 0x00000002u;
constexpr UINT32 INTERACTION_ID_SECONDARY_TAP_ = 0x00000003u;
constexpr UINT32 INTERACTION_ID_HOLD_          = 0x00000004u;
constexpr UINT32 INTERACTION_ID_DRAG_          = 0x00000005u;
constexpr UINT32 INTERACTION_ID_CROSS_SLIDE_   = 0x00000006u;

constexpr UINT32 INTERACTION_FLAG_NONE_    = 0x00000000u;
constexpr UINT32 INTERACTION_FLAG_BEGIN_   = 0x00000001u;
constexpr UINT32 INTERACTION_FLAG_END_     = 0x00000002u;
constexpr UINT32 INTERACTION_FLAG_CANCEL_  = 0x00000004u;
constexpr UINT32 INTERACTION_FLAG_INERTIA_ = 0x00000008u;

constexpr UINT32 CFG_NONE_                           = 0x00000000u;
constexpr UINT32 CFG_MANIPULATION_                   = 0x00000001u;
constexpr UINT32 CFG_MANIPULATION_TRANSLATION_X_     = 0x00000002u;
constexpr UINT32 CFG_MANIPULATION_TRANSLATION_Y_     = 0x00000004u;
constexpr UINT32 CFG_MANIPULATION_ROTATION_          = 0x00000008u;
constexpr UINT32 CFG_MANIPULATION_SCALING_           = 0x00000010u;
constexpr UINT32 CFG_MANIPULATION_TRANS_INERTIA_     = 0x00000020u;
constexpr UINT32 CFG_MANIPULATION_ROT_INERTIA_       = 0x00000040u;
constexpr UINT32 CFG_MANIPULATION_SCALE_INERTIA_     = 0x00000080u;
constexpr UINT32 CFG_MANIPULATION_RAILS_X_           = 0x00000100u;
constexpr UINT32 CFG_MANIPULATION_RAILS_Y_           = 0x00000200u;
constexpr UINT32 CFG_MANIPULATION_EXACT_             = 0x00000400u;
constexpr UINT32 CFG_MANIPULATION_MULTI_PAN_         = 0x00000800u;
constexpr UINT32 CFG_MANIPULATION_ALL_               = 0x00000FFFu;

constexpr UINT32 CFG_CROSS_SLIDE_            = 0x00000001u;
constexpr UINT32 CFG_CROSS_SLIDE_HORIZONTAL_ = 0x00000002u;
constexpr UINT32 CFG_CROSS_SLIDE_SELECT_     = 0x00000004u;
constexpr UINT32 CFG_CROSS_SLIDE_SPEED_BUMP_ = 0x00000008u;
constexpr UINT32 CFG_CROSS_SLIDE_REARRANGE_  = 0x00000010u;
constexpr UINT32 CFG_CROSS_SLIDE_EXACT_      = 0x00000020u;
constexpr UINT32 CFG_CROSS_SLIDE_ALL_        = 0x0000003Fu;

constexpr UINT32 CFG_TAP_                = 0x00000001u;
constexpr UINT32 CFG_TAP_DOUBLE_         = 0x00000002u;
constexpr UINT32 CFG_TAP_MULTI_FINGER_   = 0x00000004u;
constexpr UINT32 CFG_TAP_ALL_            = 0x00000007u;

constexpr UINT32 CFG_SECONDARY_TAP_      = 0x00000001u;
constexpr UINT32 CFG_HOLD_               = 0x00000001u;
constexpr UINT32 CFG_HOLD_ALL_           = 0x00000007u;
constexpr UINT32 CFG_DRAG_               = 0x00000001u;

constexpr UINT32 INTERACTION_STATE_IDLE_                = 0u;
constexpr UINT32 INTERACTION_STATE_IN_INTERACTION_      = 1u;
constexpr UINT32 INTERACTION_STATE_POSSIBLE_DOUBLE_TAP_ = 2u;

constexpr UINT32 PROP_MEASUREMENT_UNITS_       = 1u;
constexpr UINT32 PROP_INTERACTION_UI_FEEDBACK_ = 2u;
constexpr UINT32 PROP_FILTER_POINTERS_         = 3u;

constexpr UINT32 INERTIA_PARAM_TRANS_DECEL_ = 1u;
constexpr UINT32 INERTIA_PARAM_TRANS_DISP_  = 2u;
constexpr UINT32 INERTIA_PARAM_ROT_DECEL_   = 3u;
constexpr UINT32 INERTIA_PARAM_ROT_ANGLE_   = 4u;
constexpr UINT32 INERTIA_PARAM_EXP_DECEL_   = 5u;
constexpr UINT32 INERTIA_PARAM_EXP_EXP_     = 6u;

constexpr UINT32 CROSS_SLIDE_SELECT_START_     = 0u;
constexpr UINT32 CROSS_SLIDE_SPEED_BUMP_START_ = 1u;
constexpr UINT32 CROSS_SLIDE_SPEED_BUMP_END_   = 2u;
constexpr UINT32 CROSS_SLIDE_REARRANGE_START_  = 3u;
constexpr UINT32 CROSS_SLIDE_THRESHOLD_COUNT_  = 4u;

constexpr UINT32 CROSS_SLIDE_FLAGS_NONE_       = 0x00000000u;
constexpr UINT32 CROSS_SLIDE_FLAGS_SELECT_     = 0x00000001u;
constexpr UINT32 CROSS_SLIDE_FLAGS_SPEED_BUMP_ = 0x00000002u;
constexpr UINT32 CROSS_SLIDE_FLAGS_REARRANGE_  = 0x00000004u;

constexpr UINT32 WHEEL_PARAM_CHAR_X_  = 1u;
constexpr UINT32 WHEEL_PARAM_CHAR_Y_  = 2u;
constexpr UINT32 WHEEL_PARAM_SCALE_   = 3u;
constexpr UINT32 WHEEL_PARAM_ROT_     = 4u;
constexpr UINT32 WHEEL_PARAM_PAGE_X_  = 5u;
constexpr UINT32 WHEEL_PARAM_PAGE_Y_  = 6u;

constexpr UINT32 RAILS_UNDECIDED_ = 0u;
constexpr UINT32 RAILS_FREE_      = 1u;
constexpr UINT32 RAILS_RAILED_    = 2u;

constexpr DWORD POINTER_FLAG_DOWN_          = 0x00010000u;
constexpr DWORD POINTER_FLAG_UPDATE_        = 0x00020000u;
constexpr DWORD POINTER_FLAG_UP_            = 0x00040000u;
constexpr DWORD POINTER_FLAG_WHEEL_         = 0x00080000u;
constexpr DWORD POINTER_FLAG_HWHEEL_        = 0x00100000u;
constexpr DWORD POINTER_FLAG_CANCELED_      = 0x00008000u;
constexpr DWORD POINTER_FLAG_SECONDBUTTON_  = 0x00000020u;

constexpr DWORD PT_TOUCH_ = 2u;
constexpr DWORD PT_MOUSE_ = 4u;

constexpr float INVALID_PARAM_FLOAT = FLT_MAX;

/* ---- Exact Windows ABI structs (pinned for x64 and i386) ---- */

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
static_assert(offsetof(POINTER_INFO_, PerformanceCount) == (TT_64 ? 80 : 72), "POINTER_INFO.PerformanceCount");

struct MANIPULATION_TRANSFORM_ {
    float translationX;
    float translationY;
    float scale;
    float expansion;
    float rotation;
};
static_assert(sizeof(MANIPULATION_TRANSFORM_) == 20, "MANIPULATION_TRANSFORM size");

struct MANIPULATION_VELOCITY_ {
    float velocityX;
    float velocityY;
    float velocityExpansion;
    float velocityAngular;
};
static_assert(sizeof(MANIPULATION_VELOCITY_) == 16, "MANIPULATION_VELOCITY size");

struct INTERACTION_ARGUMENTS_MANIPULATION_ {
    MANIPULATION_TRANSFORM_ delta;
    MANIPULATION_TRANSFORM_ cumulative;
    MANIPULATION_VELOCITY_ velocity;
    UINT32 railsState;
};
static_assert(sizeof(INTERACTION_ARGUMENTS_MANIPULATION_) == 60, "INTERACTION_ARGUMENTS_MANIPULATION size");

struct INTERACTION_ARGUMENTS_TAP_ {
    UINT32 count;
};

struct INTERACTION_ARGUMENTS_CROSS_SLIDE_ {
    UINT32 flags;
};

struct INTERACTION_CONTEXT_OUTPUT_ {
    UINT32 interactionId;
    UINT32 interactionFlags;
    DWORD inputType;
    float x;
    float y;
    union {
        INTERACTION_ARGUMENTS_MANIPULATION_ manipulation;
        INTERACTION_ARGUMENTS_TAP_ tap;
        INTERACTION_ARGUMENTS_CROSS_SLIDE_ crossSlide;
    } arguments;
};
static_assert(sizeof(INTERACTION_CONTEXT_OUTPUT_) == 80, "INTERACTION_CONTEXT_OUTPUT size");
static_assert(offsetof(INTERACTION_CONTEXT_OUTPUT_, arguments) == 20, "INTERACTION_CONTEXT_OUTPUT.arguments");

struct INTERACTION_CONTEXT_CONFIGURATION_ {
    UINT32 interactionId;
    UINT32 enable;
};
static_assert(sizeof(INTERACTION_CONTEXT_CONFIGURATION_) == 8, "INTERACTION_CONTEXT_CONFIGURATION size");

struct CROSS_SLIDE_PARAMETER_ {
    UINT32 threshold;
    float distance;
};
static_assert(sizeof(CROSS_SLIDE_PARAMETER_) == 8, "CROSS_SLIDE_PARAMETER size");

typedef void (WINAPI *INTERACTION_CONTEXT_OUTPUT_CALLBACK_)(void *clientData, const INTERACTION_CONTEXT_OUTPUT_ *output);

/* ---- Internal state machine ---- */

struct PointerTrack {
    UINT32 id = 0;
    DWORD type = PT_TOUCH_;
    bool down = false;
    bool secondary = false;
    float start_x = 0.0f, start_y = 0.0f;
    float last_x = 0.0f, last_y = 0.0f;
    float cur_x = 0.0f, cur_y = 0.0f;
    DWORD start_time = 0;
    DWORD last_time = 0;
};

struct InteractionContext {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

    /* Properties */
    UINT32 measurement_units = 1; /* Win11 default = 1 (0 = HIMETRIC, 1 = SCREEN) */
    UINT32 ui_feedback = 1;       /* TRUE */
    UINT32 filter_pointers = 1;   /* TRUE */

    /* Configuration per INTERACTION_ID (indexed by id - 1: 0..5) */
    UINT32 config_flags[6] = {};

    /* Inertia parameters (indexed 0..5 for INERTIA_PARAMETER 1..6) */
    float inertia_params[6] = {
        0.001f,             /* TRANSLATION_DECELERATION */
        INVALID_PARAM_FLOAT,/* TRANSLATION_DISPLACEMENT */
        0.0001f,            /* ROTATION_DECELERATION */
        INVALID_PARAM_FLOAT,/* ROTATION_ANGLE */
        0.001f,             /* EXPANSION_DECELERATION */
        INVALID_PARAM_FLOAT /* EXPANSION_EXPANSION */
    };

    /* Cross-slide thresholds (indexed 0..3) */
    float cross_slide_dist[4] = { 200.0f, 500.0f, 1000.0f, 1500.0f };

    /* Mouse wheel parameters (indexed 0..5 for MOUSE_WHEEL_PARAMETER 1..6) */
    float wheel_params[6] = { 1.0f, 1.0f, 1.0f, 0.0f, 1.0f, 1.0f };

    /* Pivot */
    float pivot_x = 0.0f, pivot_y = 0.0f, pivot_radius = 0.0f;
    bool has_pivot = false;

    /* Callback */
    INTERACTION_CONTEXT_OUTPUT_CALLBACK_ callback = nullptr;
    void *client_data = nullptr;

    /* Active gesture / manipulation state */
    UINT32 state = INTERACTION_STATE_IDLE_;
    UINT32 active_interaction = INTERACTION_ID_NONE_;
    DWORD active_input_type = PT_TOUCH_;
    bool manipulation_started = false;
    bool hold_started = false;
    bool inertia_active = false;
    bool inertia_began = false;
    UINT32 rails_state = RAILS_UNDECIDED_;

    /* Cumulative manipulation metrics */
    MANIPULATION_TRANSFORM_ cumulative = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    MANIPULATION_VELOCITY_ velocity = { 0.0f, 0.0f, 0.0f, 0.0f };
    float last_centroid_x = 0.0f, last_centroid_y = 0.0f;
    float last_span = 0.0f;
    float last_angle = 0.0f;
    bool has_multi_baseline = false;

    /* Tap / double-tap tracking */
    bool has_prev_tap = false;
    float prev_tap_x = 0.0f, prev_tap_y = 0.0f;
    DWORD prev_tap_time = 0;

    /* Active pointers and buffered packets */
    std::vector<PointerTrack> pointers;
    std::vector<POINTER_INFO_> buffered;

    ~InteractionContext() { pthread_mutex_destroy(&lock); }

    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0)
            delete this;
    }
};

pthread_mutex_t g_ctx_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, InteractionContext *> g_ctx_table;
uintptr_t g_next_ctx_handle = 0x1001u;

InteractionContext *acquire_ctx(HANDLE h)
{
    if (!h) return nullptr;
    uintptr_t key = (uintptr_t)h;
    pthread_mutex_lock(&g_ctx_table_lock);
    auto it = g_ctx_table.find(key);
    InteractionContext *ctx = (it != g_ctx_table.end()) ? it->second : nullptr;
    if (ctx) ctx->add_ref();
    pthread_mutex_unlock(&g_ctx_table_lock);
    return ctx;
}

void extract_xy(const InteractionContext *ctx, const POINTER_INFO_ &pi, float *out_x, float *out_y)
{
    if (ctx->measurement_units == 0 && (pi.ptHimetricLocation.x != 0 || pi.ptHimetricLocation.y != 0)) {
        *out_x = (float)pi.ptHimetricLocation.x;
        *out_y = (float)pi.ptHimetricLocation.y;
    } else {
        *out_x = (float)pi.ptPixelLocation.x;
        *out_y = (float)pi.ptPixelLocation.y;
    }
}

PointerTrack *find_pointer(InteractionContext *ctx, UINT32 id)
{
    for (auto &p : ctx->pointers)
        if (p.id == id) return &p;
    return nullptr;
}

size_t count_down_pointers(const InteractionContext *ctx)
{
    size_t n = 0;
    for (const auto &p : ctx->pointers) if (p.down) ++n;
    return n;
}

void reset_active_state_locked(InteractionContext *ctx)
{
    ctx->state = INTERACTION_STATE_IDLE_;
    ctx->active_interaction = INTERACTION_ID_NONE_;
    ctx->manipulation_started = false;
    ctx->hold_started = false;
    ctx->inertia_active = false;
    ctx->inertia_began = false;
    ctx->rails_state = RAILS_UNDECIDED_;
    ctx->cumulative = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    ctx->velocity = { 0.0f, 0.0f, 0.0f, 0.0f };
    ctx->has_multi_baseline = false;
    ctx->has_prev_tap = false;
    ctx->pointers.clear();
    ctx->buffered.clear();
}

void reset_defaults_locked(InteractionContext *ctx)
{
    reset_active_state_locked(ctx);
    ctx->measurement_units = 1;
    ctx->ui_feedback = 1;
    ctx->filter_pointers = 1;
    memset(ctx->config_flags, 0, sizeof ctx->config_flags);
    ctx->inertia_params[0] = 0.001f;
    ctx->inertia_params[1] = INVALID_PARAM_FLOAT;
    ctx->inertia_params[2] = 0.0001f;
    ctx->inertia_params[3] = INVALID_PARAM_FLOAT;
    ctx->inertia_params[4] = 0.001f;
    ctx->inertia_params[5] = INVALID_PARAM_FLOAT;
    ctx->cross_slide_dist[0] = 200.0f;
    ctx->cross_slide_dist[1] = 500.0f;
    ctx->cross_slide_dist[2] = 1000.0f;
    ctx->cross_slide_dist[3] = 1500.0f;
    ctx->wheel_params[0] = 1.0f;
    ctx->wheel_params[1] = 1.0f;
    ctx->wheel_params[2] = 1.0f;
    ctx->wheel_params[3] = 0.0f;
    ctx->wheel_params[4] = 1.0f;
    ctx->wheel_params[5] = 1.0f;
    ctx->pivot_x = 0.0f;
    ctx->pivot_y = 0.0f;
    ctx->pivot_radius = 0.0f;
    ctx->has_pivot = false;
}

void compute_centroid_span_angle(const InteractionContext *ctx, float *cx, float *cy, float *span, float *angle, size_t *down_n)
{
    float sx = 0.0f, sy = 0.0f;
    size_t n = 0;
    const PointerTrack *first = nullptr, *second = nullptr;
    for (const auto &p : ctx->pointers) {
        if (!p.down) continue;
        if (!first) first = &p;
        else if (!second) second = &p;
        sx += p.cur_x;
        sy += p.cur_y;
        ++n;
    }
    *down_n = n;
    if (n == 0) { *cx = *cy = *span = *angle = 0.0f; return; }
    *cx = sx / (float)n;
    *cy = sy / (float)n;
    if (first && second) {
        float dx = second->cur_x - first->cur_x;
        float dy = second->cur_y - first->cur_y;
        *span = sqrtf(dx * dx + dy * dy);
        *angle = atan2f(dy, dx);
    } else {
        *span = 0.0f;
        *angle = 0.0f;
    }
}

static inline bool push_output_locked(std::vector<INTERACTION_CONTEXT_OUTPUT_> &out,
                                      const INTERACTION_CONTEXT_OUTPUT_ &ev)
{
    if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
    out.push_back(ev);
    return true;
}

void emit_cancel_locked(InteractionContext *ctx, std::vector<INTERACTION_CONTEXT_OUTPUT_> &out)
{
    if (ctx->active_interaction == INTERACTION_ID_NONE_ && !ctx->inertia_active) return;
    INTERACTION_CONTEXT_OUTPUT_ ev = {};
    ev.interactionId = ctx->active_interaction != INTERACTION_ID_NONE_ ? ctx->active_interaction : INTERACTION_ID_MANIPULATION_;
    ev.interactionFlags = INTERACTION_FLAG_END_ | INTERACTION_FLAG_CANCEL_;
    if (ctx->inertia_active) ev.interactionFlags |= INTERACTION_FLAG_INERTIA_;
    ev.inputType = ctx->active_input_type;
    ev.x = ctx->last_centroid_x;
    ev.y = ctx->last_centroid_y;
    if (ev.interactionId == INTERACTION_ID_MANIPULATION_) {
        ev.arguments.manipulation.delta = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        ev.arguments.manipulation.cumulative = ctx->cumulative;
        ev.arguments.manipulation.velocity = { 0.0f, 0.0f, 0.0f, 0.0f };
        ev.arguments.manipulation.railsState = ctx->rails_state;
    }
    push_output_locked(out, ev);
}

void process_single_packet_locked(InteractionContext *ctx, const POINTER_INFO_ &pi,
                                  std::vector<INTERACTION_CONTEXT_OUTPUT_> &out)
{
    if (pi.pointerId == 0) return;

    float x = 0.0f, y = 0.0f;
    extract_xy(ctx, pi, &x, &y);
    const DWORD flags = pi.pointerFlags;
    const DWORD input_type = pi.pointerType ? pi.pointerType : PT_TOUCH_;
    const UINT32 manip_cfg = ctx->config_flags[INTERACTION_ID_MANIPULATION_ - 1];
    const UINT32 tap_cfg   = ctx->config_flags[INTERACTION_ID_TAP_ - 1];
    const UINT32 sec_cfg   = ctx->config_flags[INTERACTION_ID_SECONDARY_TAP_ - 1];
    const UINT32 hold_cfg  = ctx->config_flags[INTERACTION_ID_HOLD_ - 1];
    const UINT32 drag_cfg  = ctx->config_flags[INTERACTION_ID_DRAG_ - 1];
    const UINT32 cs_cfg    = ctx->config_flags[INTERACTION_ID_CROSS_SLIDE_ - 1];

    /* Handle mouse wheel packets when manipulation is enabled */
    if ((flags & (POINTER_FLAG_WHEEL_ | POINTER_FLAG_HWHEEL_)) && (manip_cfg & CFG_MANIPULATION_)) {
        float ticks = (float)pi.InputData / 120.0f;
        float dx = (flags & POINTER_FLAG_HWHEEL_) ? ticks * ctx->wheel_params[WHEEL_PARAM_CHAR_X_ - 1] : 0.0f;
        float dy = (flags & POINTER_FLAG_WHEEL_)  ? ticks * ctx->wheel_params[WHEEL_PARAM_CHAR_Y_ - 1] : 0.0f;
        if (!(manip_cfg & CFG_MANIPULATION_TRANSLATION_X_)) dx = 0.0f;
        if (!(manip_cfg & CFG_MANIPULATION_TRANSLATION_Y_)) dy = 0.0f;
        INTERACTION_CONTEXT_OUTPUT_ ev = {};
        ev.interactionId = INTERACTION_ID_MANIPULATION_;
        ev.interactionFlags = INTERACTION_FLAG_BEGIN_ | INTERACTION_FLAG_END_;
        ev.inputType = input_type;
        ev.x = x;
        ev.y = y;
        ev.arguments.manipulation.delta = { dx, dy, 1.0f, 0.0f, 0.0f };
        ev.arguments.manipulation.cumulative = { dx, dy, 1.0f, 0.0f, 0.0f };
        ev.arguments.manipulation.railsState = RAILS_FREE_;
        push_output_locked(out, ev);
        return;
    }

    if (flags & POINTER_FLAG_CANCELED_) {
        emit_cancel_locked(ctx, out);
        reset_active_state_locked(ctx);
        return;
    }

    PointerTrack *pt = find_pointer(ctx, pi.pointerId);
    if (flags & POINTER_FLAG_DOWN_) {
        /* Stop any running inertia on fresh contact */
        if (ctx->inertia_active) {
            emit_cancel_locked(ctx, out);
            ctx->inertia_active = false;
            ctx->inertia_began = false;
            ctx->active_interaction = INTERACTION_ID_NONE_;
        }
        if (!pt) {
            if (!tt::try_vec_grow(ctx->pointers, ctx->pointers.size() + 1u)) return;
            ctx->pointers.push_back({});
            pt = &ctx->pointers.back();
            pt->id = pi.pointerId;
        }
        pt->type = input_type;
        pt->down = true;
        pt->secondary = (flags & POINTER_FLAG_SECONDBUTTON_) != 0;
        pt->start_x = pt->last_x = pt->cur_x = x;
        pt->start_y = pt->last_y = pt->cur_y = y;
        pt->start_time = pt->last_time = pi.dwTime;
        ctx->active_input_type = input_type;
        ctx->state = INTERACTION_STATE_IN_INTERACTION_;

        float cx = 0, cy = 0, span = 0, angle = 0;
        size_t dn = 0;
        compute_centroid_span_angle(ctx, &cx, &cy, &span, &angle, &dn);
        ctx->last_centroid_x = cx;
        ctx->last_centroid_y = cy;
        if (dn >= 2) {
            ctx->last_span = span;
            ctx->last_angle = angle;
            ctx->has_multi_baseline = true;
        }
        return;
    }

    if (!pt) {
        /* Tolerate UPDATE without prior DOWN if caller used AddPointerInteractionContext or jumped straight in */
        if (!(flags & POINTER_FLAG_UPDATE_)) return;
        if (!tt::try_vec_grow(ctx->pointers, ctx->pointers.size() + 1u)) return;
        ctx->pointers.push_back({});
        pt = &ctx->pointers.back();
        pt->id = pi.pointerId;
        pt->type = input_type;
        pt->down = true;
        pt->start_x = pt->last_x = pt->cur_x = x;
        pt->start_y = pt->last_y = pt->cur_y = y;
        pt->start_time = pt->last_time = pi.dwTime;
        ctx->active_input_type = input_type;
        ctx->state = INTERACTION_STATE_IN_INTERACTION_;
        ctx->last_centroid_x = x;
        ctx->last_centroid_y = y;
        return;
    }

    if (flags & POINTER_FLAG_UPDATE_) {
        pt->last_x = pt->cur_x;
        pt->last_y = pt->cur_y;
        pt->cur_x = x;
        pt->cur_y = y;
        DWORD dt_ms = (pi.dwTime > pt->last_time) ? (pi.dwTime - pt->last_time) : 0;
        pt->last_time = pi.dwTime;

        float cx = 0, cy = 0, span = 0, angle = 0;
        size_t dn = 0;
        compute_centroid_span_angle(ctx, &cx, &cy, &span, &angle, &dn);
        if (dn == 0) return;

        float dx = cx - ctx->last_centroid_x;
        float dy = cy - ctx->last_centroid_y;
        float total_dx = pt->cur_x - pt->start_x;
        float total_dy = pt->cur_y - pt->start_y;
        float total_dist = sqrtf(total_dx * total_dx + total_dy * total_dy);

        float d_scale = 1.0f;
        float d_exp = 0.0f;
        float d_rot = 0.0f;
        if (dn >= 2 && ctx->has_multi_baseline) {
            if ((manip_cfg & CFG_MANIPULATION_SCALING_) && ctx->last_span > 1.0f && span > 1.0f) {
                d_scale = span / ctx->last_span;
                d_exp = span - ctx->last_span;
            }
            if (manip_cfg & CFG_MANIPULATION_ROTATION_) {
                d_rot = angle - ctx->last_angle;
                while (d_rot > 3.14159265f) d_rot -= 6.2831853f;
                while (d_rot < -3.14159265f) d_rot += 6.2831853f;
            }
            ctx->last_span = span;
            ctx->last_angle = angle;
        }
        ctx->last_centroid_x = cx;
        ctx->last_centroid_y = cy;

        const float slop = (manip_cfg & CFG_MANIPULATION_EXACT_) ? 0.0f : 8.0f;
        bool moved_enough = (total_dist > slop) || (dn >= 2 && (fabsf(d_scale - 1.0f) > 0.01f || fabsf(d_rot) > 0.02f));

        /* Hold detection if pointer stayed still for >= 500ms */
        if (!ctx->manipulation_started && ctx->active_interaction == INTERACTION_ID_NONE_ &&
            (hold_cfg & CFG_HOLD_) && !moved_enough && pi.dwTime >= pt->start_time &&
            (pi.dwTime - pt->start_time) >= 500u && !ctx->hold_started) {
            ctx->hold_started = true;
            ctx->active_interaction = INTERACTION_ID_HOLD_;
            INTERACTION_CONTEXT_OUTPUT_ ev = {};
            ev.interactionId = INTERACTION_ID_HOLD_;
            ev.interactionFlags = INTERACTION_FLAG_BEGIN_;
            ev.inputType = input_type;
            ev.x = cx;
            ev.y = cy;
            push_output_locked(out, ev);
            return;
        }

        if (!moved_enough && !ctx->manipulation_started && ctx->active_interaction == INTERACTION_ID_NONE_)
            return;

        if (manip_cfg & CFG_MANIPULATION_) {
            float tx = (manip_cfg & CFG_MANIPULATION_TRANSLATION_X_) ? dx : 0.0f;
            float ty = (manip_cfg & CFG_MANIPULATION_TRANSLATION_Y_) ? dy : 0.0f;

            /* Rails locking */
            if (!ctx->manipulation_started) {
                if ((manip_cfg & (CFG_MANIPULATION_RAILS_X_ | CFG_MANIPULATION_RAILS_Y_)) != 0) {
                    bool prefer_x = fabsf(total_dx) >= fabsf(total_dy);
                    if ((prefer_x && (manip_cfg & CFG_MANIPULATION_RAILS_X_)) ||
                        (!prefer_x && (manip_cfg & CFG_MANIPULATION_RAILS_Y_))) {
                        ctx->rails_state = RAILS_RAILED_;
                    } else {
                        ctx->rails_state = RAILS_FREE_;
                    }
                } else {
                    ctx->rails_state = RAILS_FREE_;
                }
            }
            if (ctx->rails_state == RAILS_RAILED_) {
                if ((manip_cfg & CFG_MANIPULATION_RAILS_X_) && fabsf(total_dx) >= fabsf(total_dy)) ty = 0.0f;
                else if (manip_cfg & CFG_MANIPULATION_RAILS_Y_) tx = 0.0f;
            }

            bool first_ev = !ctx->manipulation_started;
            ctx->manipulation_started = true;
            ctx->active_interaction = INTERACTION_ID_MANIPULATION_;

            ctx->cumulative.translationX += tx;
            ctx->cumulative.translationY += ty;
            ctx->cumulative.scale *= d_scale;
            ctx->cumulative.expansion += d_exp;
            ctx->cumulative.rotation += d_rot;

            if (dt_ms > 0) {
                float dt = (float)dt_ms;
                ctx->velocity.velocityX = tx / dt;
                ctx->velocity.velocityY = ty / dt;
                ctx->velocity.velocityExpansion = d_exp / dt;
                ctx->velocity.velocityAngular = d_rot / dt;
            } else if (tx != 0.0f || ty != 0.0f) {
                /* Fallback nominal 16ms frame when timestamps are equal or zero */
                ctx->velocity.velocityX = tx / 16.0f;
                ctx->velocity.velocityY = ty / 16.0f;
                ctx->velocity.velocityExpansion = d_exp / 16.0f;
                ctx->velocity.velocityAngular = d_rot / 16.0f;
            }

            INTERACTION_CONTEXT_OUTPUT_ ev = {};
            ev.interactionId = INTERACTION_ID_MANIPULATION_;
            ev.interactionFlags = first_ev ? INTERACTION_FLAG_BEGIN_ : INTERACTION_FLAG_NONE_;
            ev.inputType = input_type;
            ev.x = cx;
            ev.y = cy;
            ev.arguments.manipulation.delta = { tx, ty, d_scale, d_exp, d_rot };
            ev.arguments.manipulation.cumulative = ctx->cumulative;
            ev.arguments.manipulation.velocity = ctx->velocity;
            ev.arguments.manipulation.railsState = ctx->rails_state;
            push_output_locked(out, ev);
        } else if (drag_cfg & CFG_DRAG_) {
            bool first_ev = (ctx->active_interaction != INTERACTION_ID_DRAG_);
            ctx->active_interaction = INTERACTION_ID_DRAG_;
            INTERACTION_CONTEXT_OUTPUT_ ev = {};
            ev.interactionId = INTERACTION_ID_DRAG_;
            ev.interactionFlags = first_ev ? INTERACTION_FLAG_BEGIN_ : INTERACTION_FLAG_NONE_;
            ev.inputType = input_type;
            ev.x = cx;
            ev.y = cy;
            push_output_locked(out, ev);
        } else if (cs_cfg & CFG_CROSS_SLIDE_) {
            bool first_ev = (ctx->active_interaction != INTERACTION_ID_CROSS_SLIDE_);
            ctx->active_interaction = INTERACTION_ID_CROSS_SLIDE_;
            float slide_d = (cs_cfg & CFG_CROSS_SLIDE_HORIZONTAL_) ? fabsf(total_dx) : fabsf(total_dy);
            UINT32 cs_flags = CROSS_SLIDE_FLAGS_NONE_;
            if ((cs_cfg & CFG_CROSS_SLIDE_REARRANGE_) &&
                ctx->cross_slide_dist[CROSS_SLIDE_REARRANGE_START_] != INVALID_PARAM_FLOAT &&
                slide_d >= ctx->cross_slide_dist[CROSS_SLIDE_REARRANGE_START_]) {
                cs_flags = CROSS_SLIDE_FLAGS_REARRANGE_;
            } else if ((cs_cfg & CFG_CROSS_SLIDE_SPEED_BUMP_) &&
                       ctx->cross_slide_dist[CROSS_SLIDE_SPEED_BUMP_START_] != INVALID_PARAM_FLOAT &&
                       slide_d >= ctx->cross_slide_dist[CROSS_SLIDE_SPEED_BUMP_START_] &&
                       (ctx->cross_slide_dist[CROSS_SLIDE_SPEED_BUMP_END_] == INVALID_PARAM_FLOAT ||
                        slide_d <= ctx->cross_slide_dist[CROSS_SLIDE_SPEED_BUMP_END_])) {
                cs_flags = CROSS_SLIDE_FLAGS_SPEED_BUMP_;
            } else if ((cs_cfg & CFG_CROSS_SLIDE_SELECT_) &&
                       ctx->cross_slide_dist[CROSS_SLIDE_SELECT_START_] != INVALID_PARAM_FLOAT &&
                       slide_d >= ctx->cross_slide_dist[CROSS_SLIDE_SELECT_START_]) {
                cs_flags = CROSS_SLIDE_FLAGS_SELECT_;
            }
            INTERACTION_CONTEXT_OUTPUT_ ev = {};
            ev.interactionId = INTERACTION_ID_CROSS_SLIDE_;
            ev.interactionFlags = first_ev ? INTERACTION_FLAG_BEGIN_ : INTERACTION_FLAG_NONE_;
            ev.inputType = input_type;
            ev.x = cx;
            ev.y = cy;
            ev.arguments.crossSlide.flags = cs_flags;
            push_output_locked(out, ev);
        }
        return;
    }

    if (flags & POINTER_FLAG_UP_) {
        pt->cur_x = x;
        pt->cur_y = y;
        pt->down = false;
        float total_dx = pt->cur_x - pt->start_x;
        float total_dy = pt->cur_y - pt->start_y;
        float total_dist = sqrtf(total_dx * total_dx + total_dy * total_dy);
        bool was_secondary = pt->secondary;
        DWORD up_time = pi.dwTime;
        size_t rem_down = count_down_pointers(ctx);
        if (rem_down < 2) ctx->has_multi_baseline = false;

        if (rem_down > 0) return; /* Still other contacts down */

        if (ctx->active_interaction == INTERACTION_ID_MANIPULATION_) {
            bool want_inertia =
                ((manip_cfg & CFG_MANIPULATION_TRANS_INERTIA_) &&
                 (fabsf(ctx->velocity.velocityX) > 0.01f || fabsf(ctx->velocity.velocityY) > 0.01f)) ||
                ((manip_cfg & CFG_MANIPULATION_ROT_INERTIA_) && fabsf(ctx->velocity.velocityAngular) > 0.001f) ||
                ((manip_cfg & CFG_MANIPULATION_SCALE_INERTIA_) && fabsf(ctx->velocity.velocityExpansion) > 0.01f);

            if (want_inertia) {
                ctx->inertia_active = true;
                ctx->inertia_began = false;
                /* Manipulation remains in INTERACTION_STATE_IN_INTERACTION_ while inertia runs */
            } else {
                INTERACTION_CONTEXT_OUTPUT_ ev = {};
                ev.interactionId = INTERACTION_ID_MANIPULATION_;
                ev.interactionFlags = INTERACTION_FLAG_END_;
                ev.inputType = input_type;
                ev.x = x;
                ev.y = y;
                ev.arguments.manipulation.delta = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
                ev.arguments.manipulation.cumulative = ctx->cumulative;
                ev.arguments.manipulation.velocity = { 0.0f, 0.0f, 0.0f, 0.0f };
                ev.arguments.manipulation.railsState = ctx->rails_state;
                push_output_locked(out, ev);
                ctx->active_interaction = INTERACTION_ID_NONE_;
                ctx->manipulation_started = false;
                ctx->state = INTERACTION_STATE_IDLE_;
                ctx->cumulative = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
                ctx->velocity = { 0.0f, 0.0f, 0.0f, 0.0f };
            }
        } else if (ctx->active_interaction == INTERACTION_ID_DRAG_ ||
                   ctx->active_interaction == INTERACTION_ID_HOLD_ ||
                   ctx->active_interaction == INTERACTION_ID_CROSS_SLIDE_) {
            INTERACTION_CONTEXT_OUTPUT_ ev = {};
            ev.interactionId = ctx->active_interaction;
            ev.interactionFlags = INTERACTION_FLAG_END_;
            ev.inputType = input_type;
            ev.x = x;
            ev.y = y;
            push_output_locked(out, ev);
            ctx->active_interaction = INTERACTION_ID_NONE_;
            ctx->hold_started = false;
            ctx->state = INTERACTION_STATE_IDLE_;
        } else if (total_dist <= 16.0f) {
            if (was_secondary && (sec_cfg & CFG_SECONDARY_TAP_)) {
                INTERACTION_CONTEXT_OUTPUT_ ev = {};
                ev.interactionId = INTERACTION_ID_SECONDARY_TAP_;
                ev.interactionFlags = INTERACTION_FLAG_NONE_;
                ev.inputType = input_type;
                ev.x = x;
                ev.y = y;
                ev.arguments.tap.count = 1;
                push_output_locked(out, ev);
                ctx->state = INTERACTION_STATE_IDLE_;
            } else if (tap_cfg & CFG_TAP_) {
                UINT32 tap_count = 1;
                if ((tap_cfg & CFG_TAP_DOUBLE_) && ctx->has_prev_tap) {
                    float dtx = x - ctx->prev_tap_x;
                    float dty = y - ctx->prev_tap_y;
                    DWORD dt = (up_time >= ctx->prev_tap_time) ? (up_time - ctx->prev_tap_time) : 0;
                    if (sqrtf(dtx * dtx + dty * dty) <= 24.0f && dt <= 500u) {
                        tap_count = 2;
                    }
                }
                INTERACTION_CONTEXT_OUTPUT_ ev = {};
                ev.interactionId = INTERACTION_ID_TAP_;
                ev.interactionFlags = INTERACTION_FLAG_NONE_;
                ev.inputType = input_type;
                ev.x = x;
                ev.y = y;
                ev.arguments.tap.count = tap_count;
                push_output_locked(out, ev);
                if (tap_count == 1 && (tap_cfg & CFG_TAP_DOUBLE_)) {
                    ctx->has_prev_tap = true;
                    ctx->prev_tap_x = x;
                    ctx->prev_tap_y = y;
                    ctx->prev_tap_time = up_time;
                    ctx->state = INTERACTION_STATE_POSSIBLE_DOUBLE_TAP_;
                } else {
                    ctx->has_prev_tap = false;
                    ctx->state = INTERACTION_STATE_IDLE_;
                }
            } else {
                ctx->state = INTERACTION_STATE_IDLE_;
            }
        } else {
            ctx->state = INTERACTION_STATE_IDLE_;
        }

        /* Prune up pointer from active list */
        ctx->pointers.erase(
            std::remove_if(ctx->pointers.begin(), ctx->pointers.end(),
                           [](const PointerTrack &p) { return !p.down; }),
            ctx->pointers.end());
    }
}

void ctx_release_unwind(void *p)
{
    if (p) ((InteractionContext *)p)->release();
}

void dispatch_outputs_and_release(InteractionContext *ctx, INTERACTION_CONTEXT_OUTPUT_CALLBACK_ cb,
                                  void *client_data, std::vector<INTERACTION_CONTEXT_OUTPUT_> &outputs)
{
    tt::UnwindUndo ctx_undo(ctx, ctx_release_unwind);
    if (!outputs.empty() && cb && tt_code_callable((const void *)cb)) {
        auto *owned = new (std::nothrow) std::vector<INTERACTION_CONTEXT_OUTPUT_>(std::move(outputs));
        if (owned) {
            tt::UnwindUndo out_undo(owned, [](void *p) { delete (std::vector<INTERACTION_CONTEXT_OUTPUT_> *)p; });
            for (const auto &ev : *owned) {
                tt::AppCall app;
                cb(client_data, &ev);
            }
            out_undo.end();
            delete owned;
        }
    }
    ctx_undo.end();
    ctx->release();
}

} // namespace

/* ------------------------------------------------------------------ exported APIs */

static WINAPI HRESULT tt_CreateInteractionContext(HANDLE *interactionContext)
{
    HANDLE zh = nullptr;
    if (!interactionContext || !tt_probe_poke_copy(interactionContext, &zh, sizeof zh))
        return E_POINTER_;

    InteractionContext *ctx = new (std::nothrow) InteractionContext();
    if (!ctx) return E_OUTOFMEMORY_;

    HANDLE h = nullptr;
    bool oom = false;
    pthread_mutex_lock(&g_ctx_table_lock);
    if (!tt::try_hash_insert_probe(g_ctx_table)) {
        oom = true;
    } else {
        for (;;) {
            uintptr_t cand = g_next_ctx_handle;
            g_next_ctx_handle += 2u;
            if (g_next_ctx_handle < 0x1001u) g_next_ctx_handle = 0x1001u;
            if (g_ctx_table.find(cand) == g_ctx_table.end()) {
                g_ctx_table[cand] = ctx;
                h = (HANDLE)cand;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_ctx_table_lock);
    if (oom) {
        delete ctx;
        return E_OUTOFMEMORY_;
    }

    if (!tt_probe_poke_copy(interactionContext, &h, sizeof h)) {
        InteractionContext *doomed = nullptr;
        pthread_mutex_lock(&g_ctx_table_lock);
        auto it = g_ctx_table.find((uintptr_t)h);
        if (it != g_ctx_table.end() && it->second == ctx) {
            doomed = it->second;
            g_ctx_table.erase(it);
        }
        pthread_mutex_unlock(&g_ctx_table_lock);
        if (doomed) doomed->release();
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_DestroyInteractionContext(HANDLE interactionContext)
{
    if (!interactionContext) return E_HANDLE_;
    uintptr_t key = (uintptr_t)interactionContext;

    InteractionContext *ctx = nullptr;
    pthread_mutex_lock(&g_ctx_table_lock);
    auto it = g_ctx_table.find(key);
    if (it != g_ctx_table.end()) {
        ctx = it->second;
        g_ctx_table.erase(it);
    }
    pthread_mutex_unlock(&g_ctx_table_lock);

    if (!ctx) return E_HANDLE_;
    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_RegisterOutputCallbackInteractionContext(
    HANDLE interactionContext, INTERACTION_CONTEXT_OUTPUT_CALLBACK_ outputCallback, void *clientData)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!outputCallback) {
        ctx->release();
        return E_POINTER_;
    }
    if (!tt_code_callable((const void *)outputCallback)) {
        ctx->release();
        return E_INVALIDARG_;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->callback = outputCallback;
    ctx->client_data = clientData;
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_SetInteractionConfigurationInteractionContext(
    HANDLE interactionContext, UINT32 configurationCount, const INTERACTION_CONTEXT_CONFIGURATION_ *configuration)
{
    if (!interactionContext) return E_HANDLE_;
    if (configurationCount == 0) return E_INVALIDARG_;
    if (!configuration) return E_POINTER_;

    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)configurationCount, sizeof(INTERACTION_CONTEXT_CONFIGURATION_), &bytes) ||
        !tt_mem_readable(configuration, bytes))
        return E_POINTER_;

    std::vector<INTERACTION_CONTEXT_CONFIGURATION_> copy;
    if (!tt::try_vec_grow(copy, configurationCount)) return E_OUTOFMEMORY;
    copy.resize(configurationCount);
    if (!tt_peek_copy(copy.data(), configuration, bytes)) return E_POINTER_;

    for (UINT32 i = 0; i < configurationCount; ++i) {
        if (copy[i].interactionId == INTERACTION_ID_NONE_ ||
            copy[i].interactionId > INTERACTION_ID_CROSS_SLIDE_)
            return E_INVALIDARG_;
    }

    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    pthread_mutex_lock(&ctx->lock);
    for (UINT32 i = 0; i < configurationCount; ++i)
        ctx->config_flags[copy[i].interactionId - 1] = copy[i].enable;
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_GetInteractionConfigurationInteractionContext(
    HANDLE interactionContext, UINT32 configurationCount, INTERACTION_CONTEXT_CONFIGURATION_ *configuration)
{
    if (!interactionContext) return E_HANDLE_;
    if (configurationCount == 0) return S_OK_;
    if (!configuration) return E_POINTER_;

    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)configurationCount, sizeof(INTERACTION_CONTEXT_CONFIGURATION_), &bytes) ||
        !tt_mem_readable(configuration, bytes) || !tt_mem_writable(configuration, bytes))
        return E_POINTER_;

    std::vector<INTERACTION_CONTEXT_CONFIGURATION_> copy;
    if (!tt::try_vec_grow(copy, configurationCount)) return E_OUTOFMEMORY;
    copy.resize(configurationCount);
    if (!tt_peek_copy(copy.data(), configuration, bytes)) return E_POINTER_;

    for (UINT32 i = 0; i < configurationCount; ++i) {
        if (copy[i].interactionId == INTERACTION_ID_NONE_ ||
            copy[i].interactionId > INTERACTION_ID_CROSS_SLIDE_)
            return E_INVALIDARG_;
    }

    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    pthread_mutex_lock(&ctx->lock);
    for (UINT32 i = 0; i < configurationCount; ++i)
        copy[i].enable = ctx->config_flags[copy[i].interactionId - 1];
    pthread_mutex_unlock(&ctx->lock);

    bool ok = tt_poke_copy(configuration, copy.data(), bytes);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_SetPropertyInteractionContext(
    HANDLE interactionContext, UINT32 contextProperty, UINT32 value)
{
    if (!interactionContext) return E_HANDLE_;
    if ((contextProperty != PROP_MEASUREMENT_UNITS_ &&
         contextProperty != PROP_INTERACTION_UI_FEEDBACK_ &&
         contextProperty != PROP_FILTER_POINTERS_) ||
        value > 1u)
        return E_INVALIDARG_;

    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    pthread_mutex_lock(&ctx->lock);
    switch (contextProperty) {
    case PROP_MEASUREMENT_UNITS_:       ctx->measurement_units = value; break;
    case PROP_INTERACTION_UI_FEEDBACK_: ctx->ui_feedback = value; break;
    case PROP_FILTER_POINTERS_:         ctx->filter_pointers = value; break;
    }
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_GetPropertyInteractionContext(
    HANDLE interactionContext, UINT32 contextProperty, UINT32 *value)
{
    if (!interactionContext) return E_HANDLE_;
    if (contextProperty != PROP_MEASUREMENT_UNITS_ &&
        contextProperty != PROP_INTERACTION_UI_FEEDBACK_ &&
        contextProperty != PROP_FILTER_POINTERS_)
        return E_INVALIDARG_;
    if (!value || !tt_mem_writable(value, sizeof *value)) return E_POINTER_;

    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    UINT32 out = 0;
    pthread_mutex_lock(&ctx->lock);
    switch (contextProperty) {
    case PROP_MEASUREMENT_UNITS_:       out = ctx->measurement_units; break;
    case PROP_INTERACTION_UI_FEEDBACK_: out = ctx->ui_feedback; break;
    case PROP_FILTER_POINTERS_:         out = ctx->filter_pointers; break;
    }
    pthread_mutex_unlock(&ctx->lock);

    bool ok = tt_poke(value, out);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_SetInertiaParameterInteractionContext(
    HANDLE interactionContext, UINT32 inertiaParameter, float value)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    if (inertiaParameter < INERTIA_PARAM_TRANS_DECEL_ || inertiaParameter > INERTIA_PARAM_EXP_EXP_) {
        ctx->release();
        return E_INVALIDARG_;
    }

    const bool is_invalid_sentinel = (value == INVALID_PARAM_FLOAT);
    if (!is_invalid_sentinel) {
        if (!isfinite(value)) { ctx->release(); return E_INVALIDARG_; }
        switch (inertiaParameter) {
        case INERTIA_PARAM_TRANS_DECEL_:
        case INERTIA_PARAM_ROT_DECEL_:
        case INERTIA_PARAM_EXP_DECEL_:
            if (value <= 0.0f) { ctx->release(); return E_INVALIDARG_; }
            break;
        case INERTIA_PARAM_TRANS_DISP_:
        case INERTIA_PARAM_ROT_ANGLE_:
            if (value < 0.0f) { ctx->release(); return E_INVALIDARG_; }
            break;
        case INERTIA_PARAM_EXP_EXP_:
            /* Expansion target may be negative (shrink) or positive (grow) */
            break;
        }
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->inertia_params[inertiaParameter - 1] = value;
    /* Deceleration and desired displacement/angle/expansion are mutually paired on Windows */
    if (!is_invalid_sentinel) {
        if (inertiaParameter == INERTIA_PARAM_TRANS_DECEL_)      ctx->inertia_params[INERTIA_PARAM_TRANS_DISP_ - 1] = INVALID_PARAM_FLOAT;
        else if (inertiaParameter == INERTIA_PARAM_TRANS_DISP_)  ctx->inertia_params[INERTIA_PARAM_TRANS_DECEL_ - 1] = INVALID_PARAM_FLOAT;
        else if (inertiaParameter == INERTIA_PARAM_ROT_DECEL_)   ctx->inertia_params[INERTIA_PARAM_ROT_ANGLE_ - 1] = INVALID_PARAM_FLOAT;
        else if (inertiaParameter == INERTIA_PARAM_ROT_ANGLE_)   ctx->inertia_params[INERTIA_PARAM_ROT_DECEL_ - 1] = INVALID_PARAM_FLOAT;
        else if (inertiaParameter == INERTIA_PARAM_EXP_DECEL_)   ctx->inertia_params[INERTIA_PARAM_EXP_EXP_ - 1] = INVALID_PARAM_FLOAT;
        else if (inertiaParameter == INERTIA_PARAM_EXP_EXP_)     ctx->inertia_params[INERTIA_PARAM_EXP_DECEL_ - 1] = INVALID_PARAM_FLOAT;
    }
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_GetInertiaParameterInteractionContext(
    HANDLE interactionContext, UINT32 inertiaParameter, float *value)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!value || !tt_mem_writable(value, sizeof *value)) { ctx->release(); return E_POINTER_; }
    if (inertiaParameter < INERTIA_PARAM_TRANS_DECEL_ || inertiaParameter > INERTIA_PARAM_EXP_EXP_) {
        ctx->release();
        return E_INVALIDARG_;
    }

    UINT32 need_flag = 0;
    if (inertiaParameter == INERTIA_PARAM_TRANS_DECEL_ || inertiaParameter == INERTIA_PARAM_TRANS_DISP_)
        need_flag = CFG_MANIPULATION_TRANS_INERTIA_;
    else if (inertiaParameter == INERTIA_PARAM_ROT_DECEL_ || inertiaParameter == INERTIA_PARAM_ROT_ANGLE_)
        need_flag = CFG_MANIPULATION_ROT_INERTIA_;
    else
        need_flag = CFG_MANIPULATION_SCALE_INERTIA_;

    pthread_mutex_lock(&ctx->lock);
    UINT32 mcfg = ctx->config_flags[INTERACTION_ID_MANIPULATION_ - 1];
    bool enabled = ((mcfg & CFG_MANIPULATION_) != 0) && ((mcfg & need_flag) != 0);
    float out = ctx->inertia_params[inertiaParameter - 1];
    pthread_mutex_unlock(&ctx->lock);

    if (!enabled) {
        ctx->release();
        return E_ILLEGAL_METHOD_CALL_;
    }

    bool ok = tt_poke_copy(value, &out, sizeof out);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_SetCrossSlideParametersInteractionContext(
    HANDLE interactionContext, UINT32 parameterCount, CROSS_SLIDE_PARAMETER_ *crossSlideParameters)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!crossSlideParameters) { ctx->release(); return E_POINTER_; }
    if (parameterCount == 0 || parameterCount > CROSS_SLIDE_THRESHOLD_COUNT_) {
        ctx->release();
        return E_INVALIDARG_;
    }

    size_t bytes = (size_t)parameterCount * sizeof(CROSS_SLIDE_PARAMETER_);
    if (!tt_mem_readable(crossSlideParameters, bytes)) { ctx->release(); return E_POINTER_; }

    CROSS_SLIDE_PARAMETER_ params[4] = {};
    if (!tt_peek_copy(params, crossSlideParameters, bytes)) { ctx->release(); return E_POINTER_; }

    bool seen[4] = {};
    for (UINT32 i = 0; i < parameterCount; ++i) {
        if (params[i].threshold >= CROSS_SLIDE_THRESHOLD_COUNT_ || seen[params[i].threshold]) {
            ctx->release();
            return E_INVALIDARG_;
        }
        seen[params[i].threshold] = true;
        if (params[i].distance != INVALID_PARAM_FLOAT && (!isfinite(params[i].distance) || params[i].distance < 0.0f)) {
            ctx->release();
            return E_INVALIDARG_;
        }
    }

    pthread_mutex_lock(&ctx->lock);
    float candidate[4];
    memcpy(candidate, ctx->cross_slide_dist, sizeof candidate);
    for (UINT32 i = 0; i < parameterCount; ++i)
        candidate[params[i].threshold] = params[i].distance;

    /* Enforce monotonic non-decreasing order among active thresholds */
    float prev = -1.0f;
    bool mono_ok = true;
    for (UINT32 t = 0; t < CROSS_SLIDE_THRESHOLD_COUNT_; ++t) {
        if (candidate[t] == INVALID_PARAM_FLOAT) continue;
        if (prev >= 0.0f && candidate[t] < prev) { mono_ok = false; break; }
        prev = candidate[t];
    }
    if (mono_ok) memcpy(ctx->cross_slide_dist, candidate, sizeof candidate);
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return mono_ok ? S_OK_ : E_INVALIDARG_;
}

static WINAPI HRESULT tt_GetCrossSlideParameterInteractionContext(
    HANDLE interactionContext, UINT32 threshold, float *distance)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!distance || !tt_mem_writable(distance, sizeof *distance)) { ctx->release(); return E_POINTER_; }
    if (threshold >= CROSS_SLIDE_THRESHOLD_COUNT_) { ctx->release(); return E_INVALIDARG_; }

    pthread_mutex_lock(&ctx->lock);
    bool enabled = (ctx->config_flags[INTERACTION_ID_CROSS_SLIDE_ - 1] & CFG_CROSS_SLIDE_) != 0;
    float out = ctx->cross_slide_dist[threshold];
    pthread_mutex_unlock(&ctx->lock);

    if (!enabled) {
        ctx->release();
        return E_ILLEGAL_METHOD_CALL_;
    }

    bool ok = tt_poke_copy(distance, &out, sizeof out);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_SetMouseWheelParameterInteractionContext(
    HANDLE interactionContext, UINT32 parameter, float value)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (parameter < WHEEL_PARAM_CHAR_X_ || parameter > WHEEL_PARAM_PAGE_Y_) {
        ctx->release();
        return E_INVALIDARG_;
    }
    if (!isfinite(value)) { ctx->release(); return E_INVALIDARG_; }
    if (parameter == WHEEL_PARAM_SCALE_ && (value <= 0.0f || value == 1.0f)) { ctx->release(); return E_INVALIDARG_; }
    if (parameter != WHEEL_PARAM_ROT_ && value < 0.0f) { ctx->release(); return E_INVALIDARG_; }

    pthread_mutex_lock(&ctx->lock);
    ctx->wheel_params[parameter - 1] = value;
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_GetMouseWheelParameterInteractionContext(
    HANDLE interactionContext, UINT32 parameter, float *value)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!value || !tt_mem_writable(value, sizeof *value)) { ctx->release(); return E_POINTER_; }
    if (parameter < WHEEL_PARAM_CHAR_X_ || parameter > WHEEL_PARAM_PAGE_Y_) {
        ctx->release();
        return E_INVALIDARG_;
    }

    pthread_mutex_lock(&ctx->lock);
    float out = ctx->wheel_params[parameter - 1];
    pthread_mutex_unlock(&ctx->lock);

    bool ok = tt_poke_copy(value, &out, sizeof out);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_SetPivotInteractionContext(
    HANDLE interactionContext, float x, float y, float radius)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!isfinite(x) || !isfinite(y) || !isfinite(radius) || radius < 0.0f) {
        ctx->release();
        return E_INVALIDARG_;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->pivot_x = x;
    ctx->pivot_y = y;
    ctx->pivot_radius = radius;
    ctx->has_pivot = (radius > 0.0f);
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_GetStateInteractionContext(
    HANDLE interactionContext, const POINTER_INFO_ *pointerInfo, UINT32 *state)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (!state || !tt_mem_writable(state, sizeof *state)) { ctx->release(); return E_POINTER_; }
    if (pointerInfo && !tt_mem_readable(pointerInfo, sizeof(POINTER_INFO_))) {
        ctx->release();
        return E_POINTER_;
    }

    pthread_mutex_lock(&ctx->lock);
    UINT32 st = ctx->state;
    pthread_mutex_unlock(&ctx->lock);

    bool ok = tt_poke(state, st);
    ctx->release();
    return ok ? S_OK_ : E_POINTER_;
}

static WINAPI HRESULT tt_AddPointerInteractionContext(HANDLE interactionContext, UINT32 pointerId)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (pointerId == 0) { ctx->release(); return E_INVALIDARG_; }

    HRESULT hr = S_OK_;
    pthread_mutex_lock(&ctx->lock);
    if (find_pointer(ctx, pointerId)) {
        hr = E_INVALIDARG_;
    } else if (!tt::try_vec_grow(ctx->pointers, ctx->pointers.size() + 1u)) {
        hr = E_OUTOFMEMORY_;
    } else {
        PointerTrack pt = {};
        pt.id = pointerId;
        ctx->pointers.push_back(pt);
    }
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return hr;
}

static WINAPI HRESULT tt_RemovePointerInteractionContext(HANDLE interactionContext, UINT32 pointerId)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (pointerId == 0) { ctx->release(); return E_INVALIDARG_; }

    pthread_mutex_lock(&ctx->lock);
    ctx->pointers.erase(
        std::remove_if(ctx->pointers.begin(), ctx->pointers.end(),
                       [pointerId](const PointerTrack &p) { return p.id == pointerId; }),
        ctx->pointers.end());
    if (count_down_pointers(ctx) == 0 && !ctx->inertia_active &&
        ctx->state == INTERACTION_STATE_IN_INTERACTION_) {
        ctx->state = INTERACTION_STATE_IDLE_;
        ctx->active_interaction = INTERACTION_ID_NONE_;
        ctx->manipulation_started = false;
        ctx->hold_started = false;
    }
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI HRESULT tt_BufferPointerPacketsInteractionContext(
    HANDLE interactionContext, UINT32 entriesCount, const POINTER_INFO_ *pointerInfo)
{
    if (!interactionContext) return E_HANDLE_;
    if (entriesCount == 0) return E_INVALIDARG_;
    if (!pointerInfo) return E_POINTER_;

    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)entriesCount, sizeof(POINTER_INFO_), &bytes) ||
        !tt_mem_readable(pointerInfo, bytes))
        return E_POINTER_;

    std::unique_ptr<POINTER_INFO_[]> copy(new (std::nothrow) POINTER_INFO_[entriesCount]);
    if (!copy) return E_OUTOFMEMORY_;
    if (!tt_peek_copy(copy.get(), pointerInfo, bytes)) return E_POINTER_;
    for (UINT32 i = 0; i < entriesCount; ++i) {
        if (copy[i].pointerType > 5u) return (HRESULT)0x80400005u;
    }

    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    HRESULT hr = S_OK_;
    pthread_mutex_lock(&ctx->lock);
    size_t new_n = 0;
    if (!tt::checked_add(ctx->buffered.size(), (size_t)entriesCount, &new_n) ||
        !tt::try_vec_grow(ctx->buffered, new_n)) {
        hr = E_OUTOFMEMORY_;
    } else {
        /* Windows BufferPointerPacketsInteractionContext takes newest-first history; append oldest-first */
        for (UINT32 i = entriesCount; i > 0; --i)
            ctx->buffered.push_back(copy[i - 1]);
    }
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return hr;
}

static WINAPI HRESULT tt_ProcessBufferedPacketsInteractionContext(HANDLE interactionContext)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    std::vector<INTERACTION_CONTEXT_OUTPUT_> outputs;
    INTERACTION_CONTEXT_OUTPUT_CALLBACK_ cb = nullptr;
    void *client_data = nullptr;

    {
        pthread_mutex_lock(&ctx->lock);
        std::vector<POINTER_INFO_> batch;
        batch.swap(ctx->buffered);
        for (const auto &pkt : batch) {
            if (!pkt.sourceDevice || pkt.pointerId == 0 || pkt.pointerType == 0 || pkt.pointerType > 5u) {
                pthread_mutex_unlock(&ctx->lock);
                ctx->release();
                return INPUT_E_PACKET_;
            }
        }
        for (const auto &pkt : batch)
            process_single_packet_locked(ctx, pkt, outputs);
        cb = ctx->callback;
        client_data = ctx->client_data;
        pthread_mutex_unlock(&ctx->lock);
    }

    dispatch_outputs_and_release(ctx, cb, client_data, outputs);
    return S_OK_;
}

static WINAPI HRESULT tt_ProcessPointerFramesInteractionContext(
    HANDLE interactionContext, UINT32 entriesCount, UINT32 pointerCount, const POINTER_INFO_ *pointerInfo)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    if (entriesCount == 0 || pointerCount == 0) { ctx->release(); return E_INVALIDARG_; }
    if (!pointerInfo) { ctx->release(); return E_POINTER_; }

    UINT32 total32 = 0;
    size_t bytes = 0;
    if (__builtin_mul_overflow(entriesCount, pointerCount, &total32) ||
        __builtin_mul_overflow((size_t)total32, sizeof(POINTER_INFO_), &bytes)) {
        ctx->release();
        return E_INVALIDARG_;
    }
    size_t total = (size_t)total32;
    if (!tt_mem_readable(pointerInfo, bytes)) {
        ctx->release();
        return E_POINTER_;
    }

    std::vector<INTERACTION_CONTEXT_OUTPUT_> outputs;
    INTERACTION_CONTEXT_OUTPUT_CALLBACK_ cb = nullptr;
    void *client_data = nullptr;

    {
        std::unique_ptr<POINTER_INFO_[]> copy(new (std::nothrow) POINTER_INFO_[total]);
        if (!copy) {
            ctx->release();
            return E_OUTOFMEMORY_;
        }
        if (!tt_peek_copy(copy.get(), pointerInfo, bytes)) {
            ctx->release();
            return E_POINTER_;
        }
        for (size_t i = 0; i < total; ++i) {
            if (!copy[i].sourceDevice || copy[i].pointerId == 0 || copy[i].pointerType == 0 || copy[i].pointerType > 5u) {
                ctx->release();
                return INPUT_E_PACKET_;
            }
        }

        pthread_mutex_lock(&ctx->lock);
        /* Frames are ordered newest-first; process oldest frame first */
        for (UINT32 f = entriesCount; f > 0; --f) {
            size_t base = (size_t)(f - 1) * (size_t)pointerCount;
            for (UINT32 p = 0; p < pointerCount; ++p)
                process_single_packet_locked(ctx, copy[base + p], outputs);
        }
        cb = ctx->callback;
        client_data = ctx->client_data;
        pthread_mutex_unlock(&ctx->lock);
    }

    dispatch_outputs_and_release(ctx, cb, client_data, outputs);
    return S_OK_;
}

static WINAPI HRESULT tt_ProcessInertiaInteractionContext(HANDLE interactionContext)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    std::vector<INTERACTION_CONTEXT_OUTPUT_> outputs;
    INTERACTION_CONTEXT_OUTPUT_CALLBACK_ cb = nullptr;
    void *client_data = nullptr;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->inertia_active) {
        if (!tt::try_vec_grow(outputs, 1u)) {
            pthread_mutex_unlock(&ctx->lock);
            ctx->release();
            return E_OUTOFMEMORY_;
        }
        const float dt = 16.0f; /* 16ms inertia tick */
        float vx = ctx->velocity.velocityX;
        float vy = ctx->velocity.velocityY;
        float ve = ctx->velocity.velocityExpansion;
        float va = ctx->velocity.velocityAngular;

        float decel_t = ctx->inertia_params[INERTIA_PARAM_TRANS_DECEL_ - 1];
        if (decel_t == INVALID_PARAM_FLOAT || decel_t <= 0.0f) {
            float disp = ctx->inertia_params[INERTIA_PARAM_TRANS_DISP_ - 1];
            float speed = sqrtf(vx * vx + vy * vy);
            if (disp != INVALID_PARAM_FLOAT && disp > 0.0f && speed > 0.0f) {
                decel_t = (speed * speed) / (2.0f * disp);
                if (decel_t < 0.0001f) decel_t = 0.0001f;
            } else {
                decel_t = 0.001f;
            }
        }
        float decel_r = ctx->inertia_params[INERTIA_PARAM_ROT_DECEL_ - 1];
        if (decel_r == INVALID_PARAM_FLOAT || decel_r <= 0.0f) decel_r = 0.0001f;
        float decel_e = ctx->inertia_params[INERTIA_PARAM_EXP_DECEL_ - 1];
        if (decel_e == INVALID_PARAM_FLOAT || decel_e <= 0.0f) decel_e = 0.001f;

        auto decay_vel = [](float v, float decel, float step_dt) -> float {
            float mag = fabsf(v);
            float drop = decel * step_dt;
            if (mag <= drop) return 0.0f;
            return (v > 0.0f) ? (mag - drop) : -(mag - drop);
        };

        float dx = vx * dt;
        float dy = vy * dt;
        float de = ve * dt;
        float da = va * dt;

        ctx->velocity.velocityX = decay_vel(vx, decel_t, dt);
        ctx->velocity.velocityY = decay_vel(vy, decel_t, dt);
        ctx->velocity.velocityExpansion = decay_vel(ve, decel_e, dt);
        ctx->velocity.velocityAngular = decay_vel(va, decel_r, dt);

        ctx->cumulative.translationX += dx;
        ctx->cumulative.translationY += dy;
        ctx->cumulative.expansion += de;
        ctx->cumulative.rotation += da;
        ctx->last_centroid_x += dx;
        ctx->last_centroid_y += dy;

        bool stopped = (ctx->velocity.velocityX == 0.0f && ctx->velocity.velocityY == 0.0f &&
                        ctx->velocity.velocityExpansion == 0.0f && ctx->velocity.velocityAngular == 0.0f);

        UINT32 flags = INTERACTION_FLAG_INERTIA_;
        if (!ctx->inertia_began) { flags |= INTERACTION_FLAG_BEGIN_; ctx->inertia_began = true; }
        if (stopped) flags |= INTERACTION_FLAG_END_;

        INTERACTION_CONTEXT_OUTPUT_ ev = {};
        ev.interactionId = INTERACTION_ID_MANIPULATION_;
        ev.interactionFlags = flags;
        ev.inputType = ctx->active_input_type;
        ev.x = ctx->last_centroid_x;
        ev.y = ctx->last_centroid_y;
        ev.arguments.manipulation.delta = { dx, dy, 1.0f, de, da };
        ev.arguments.manipulation.cumulative = ctx->cumulative;
        ev.arguments.manipulation.velocity = ctx->velocity;
        ev.arguments.manipulation.railsState = ctx->rails_state;
        outputs.push_back(ev);

        if (stopped) {
            ctx->inertia_active = false;
            ctx->inertia_began = false;
            ctx->active_interaction = INTERACTION_ID_NONE_;
            ctx->manipulation_started = false;
            ctx->state = INTERACTION_STATE_IDLE_;
            ctx->cumulative = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        }
    }
    cb = ctx->callback;
    client_data = ctx->client_data;
    pthread_mutex_unlock(&ctx->lock);

    dispatch_outputs_and_release(ctx, cb, client_data, outputs);
    return S_OK_;
}

static WINAPI HRESULT tt_StopInteractionContext(HANDLE interactionContext)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    std::vector<INTERACTION_CONTEXT_OUTPUT_> outputs;
    INTERACTION_CONTEXT_OUTPUT_CALLBACK_ cb = nullptr;
    void *client_data = nullptr;

    pthread_mutex_lock(&ctx->lock);
    emit_cancel_locked(ctx, outputs);
    reset_active_state_locked(ctx);
    cb = ctx->callback;
    client_data = ctx->client_data;
    pthread_mutex_unlock(&ctx->lock);

    dispatch_outputs_and_release(ctx, cb, client_data, outputs);
    return S_OK_;
}

static WINAPI HRESULT tt_ResetInteractionContext(HANDLE interactionContext)
{
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;

    /* MSDN: ResetInteractionContext resets state, configuration, and parameters to defaults
     * without emitting output callbacks (unlike StopInteractionContext). */
    pthread_mutex_lock(&ctx->lock);
    reset_defaults_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);

    ctx->release();
    return S_OK_;
}

static WINAPI LRESULT tt_DefaultInputHandler(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (!hwnd) return 0;
    static void *s_def_proc = nullptr;
    auto def_proc = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))tt_cached_builtin(&s_def_proc, "user32", "DefWindowProcW");
    return def_proc ? def_proc(hwnd, msg, wParam, lParam) : 0;
}

static WINAPI HRESULT tt_ninput_ordinal_2502(HANDLE interactionContext, void *a, void *b)
{
    (void)a; (void)b;
    InteractionContext *ctx = acquire_ctx(interactionContext);
    if (!ctx) return E_HANDLE_;
    ctx->release();
    return S_OK_;
}

TT_EXPORTS("ninput", ninput,
    TT_X(DefaultInputHandler),
    TT_X(CreateInteractionContext),
    TT_X(DestroyInteractionContext),
    TT_X(SetInteractionConfigurationInteractionContext),
    TT_X(GetInteractionConfigurationInteractionContext),
    TT_X(SetPropertyInteractionContext),
    TT_X(GetPropertyInteractionContext),
    TT_X(GetStateInteractionContext),
    TT_X(RegisterOutputCallbackInteractionContext),
    TT_X(AddPointerInteractionContext),
    TT_X(RemovePointerInteractionContext),
    TT_X(BufferPointerPacketsInteractionContext),
    TT_X(ProcessBufferedPacketsInteractionContext),
    TT_X(ProcessPointerFramesInteractionContext),
    TT_X(ProcessInertiaInteractionContext),
    TT_X(SetInertiaParameterInteractionContext),
    TT_X(GetInertiaParameterInteractionContext),
    TT_X(SetCrossSlideParametersInteractionContext),
    TT_X(GetCrossSlideParameterInteractionContext),
    TT_X(SetMouseWheelParameterInteractionContext),
    TT_X(GetMouseWheelParameterInteractionContext),
    TT_X(SetPivotInteractionContext),
    TT_X(ResetInteractionContext),
    TT_X(StopInteractionContext),
    { "#2502", (void *)tt_ninput_ordinal_2502 })
