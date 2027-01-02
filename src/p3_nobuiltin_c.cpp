/*
 * P3 no-builtin Batch 3 (final 2 isolated Windows DLLs, 216 + 4 plumbing = 220 exports):
 *   1. chakra.dll   (156 + 4 plumbing): Microsoft Chakra / JSRT JavaScript Runtime Engine,
 *                                       MemProtectHeap, and RecyclerNativeHeap.
 *   2. npptools.dll (60):               Windows Network Monitor (NetMon) NPP Blob store,
 *                                       filters, file/registry serialization, COM INPP
 *                                       interface, NmHeap allocator, events, and reg helpers.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/crc32.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/file_save.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/reg_list.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "com.h"
#include "util/com_publish.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>


/* Named namespace for all COM interfaces/classes (prevents GCC IPA devirtualization on guest pointers). */
namespace tt_p3_nobuiltin_c {

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

using tt::IUnknown;

static inline __attribute__((always_inline)) bool p3c_poke_bool(bool *dst, bool v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && tt_probe_poke_u8(dst, v ? 1u : 0u);
}

static inline __attribute__((always_inline)) bool p3c_poke_u16(void *dst, uint16_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint16_t) - 1u >= a && tt_probe_poke_u16(dst, v);
}

static inline __attribute__((always_inline)) bool p3c_poke_u64(void *dst, uint64_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint64_t) - 1u >= a && tt_probe_poke_u64(dst, v);
}

static inline __attribute__((always_inline)) bool p3c_poke_size(size_t *dst, size_t v)
{
    static_assert(sizeof(size_t) == sizeof(void *));
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), reinterpret_cast<void *>(v));
}

/* ================================================================== Common Helpers */

static bool read_guest_wstr(const WCHAR *ws, std::u16string *out, size_t /*max_chars*/ = 0)
{
    return out && tt_peek_guest_wstr(ws, *out);
}

static bool read_guest_wstr_len(const WCHAR *ws, size_t len, std::u16string *out, size_t /*max_chars*/ = 0)
{
    return out && tt_peek_guest_wstr_n(ws, len, *out);
}

static bool read_guest_astr(const char *s, std::string *out, size_t /*max_chars*/ = 0)
{
    return out && tt_peek_guest_astr(s, *out);
}

static std::string ascii_lower(const std::string &s) { return tt_ascii_lower_str(s); }

/* ==================================================================
 * 1. chakra.dll (156 + 4 plumbing = 160 exports)
 * ================================================================== */

enum JsErrorCode : uint32_t {
    JsNoError                        = 0,
    JsErrorInvalidArgument           = 0x10001u,
    JsErrorNullArgument              = 0x10002u,
    JsErrorNoCurrentContext          = 0x10003u,
    JsErrorInExceptionState          = 0x10004u,
    JsErrorNotImplemented            = 0x10005u,
    JsErrorWrongThread               = 0x10006u,
    JsErrorRuntimeInUse              = 0x10007u,
    JsErrorBadSerializedScript       = 0x10008u,
    JsErrorInDisabledState           = 0x10009u,
    JsErrorCannotDisableExecution    = 0x1000Au,
    JsErrorHeapEnumInProgress        = 0x1000Bu,
    JsErrorArgumentNotObject         = 0x1000Cu,
    JsErrorInProfileCallback         = 0x1000Du,
    JsErrorInThreadServiceCallback   = 0x1000Eu,
    JsErrorCannotSerializeDebugScript= 0x1000Fu,
    JsErrorAlreadyDebuggingContext   = 0x10010u,
    JsErrorAlreadyProfilingContext   = 0x10011u,
    JsErrorIdleNotEnabled            = 0x10012u,
    JsErrorOutOfMemory               = 0x20001u,
    JsErrorScriptException           = 0x30001u,
    JsErrorScriptCompile             = 0x30002u,
    JsErrorScriptTerminated          = 0x30003u,
    JsErrorScriptEvalDisabled        = 0x30004u,
    JsErrorFatal                     = 0x40001u
};

enum JsValueType : uint32_t {
    JsUndefined   = 0,
    JsNull        = 1,
    JsNumber      = 2,
    JsString      = 3,
    JsBoolean     = 4,
    JsObject      = 5,
    JsFunction    = 6,
    JsError       = 7,
    JsArray       = 8,
    JsSymbol      = 9,
    JsArrayBuffer = 10,
    JsTypedArray  = 11,
    JsDataView    = 12
};

enum JsTypedArrayType : uint32_t {
    JsArrayTypeInt8         = 0,
    JsArrayTypeUint8        = 1,
    JsArrayTypeUint8Clamped = 2,
    JsArrayTypeInt16        = 3,
    JsArrayTypeUint16       = 4,
    JsArrayTypeInt32        = 5,
    JsArrayTypeUint32       = 6,
    JsArrayTypeFloat32      = 7,
    JsArrayTypeFloat64      = 8
};

enum JsPropertyIdType : uint32_t {
    JsPropertyIdTypeString = 0,
    JsPropertyIdTypeSymbol = 1
};

enum JsRuntimeAttributes : uint32_t {
    JsRuntimeAttributeNone                   = 0x00000000u,
    JsRuntimeAttributeDisableBackgroundWork  = 0x00000001u,
    JsRuntimeAttributeAllowScriptInterrupt   = 0x00000002u,
    JsRuntimeAttributeEnableIdleProcessing   = 0x00000004u,
    JsRuntimeAttributeDisableNativeCodeGen   = 0x00000008u,
    JsRuntimeAttributeDisableEval            = 0x00000010u,
    JsRuntimeAttributeEnableExperimentalFeat = 0x00000020u
};

enum JsMemoryEventType : uint32_t {
    JsMemoryAllocate = 0,
    JsMemoryFree     = 1,
    JsMemoryFailure  = 2
};

typedef void *JsRuntimeHandle;
typedef void *JsRef;
typedef JsRef JsContextRef;
typedef JsRef JsValueRef;
typedef JsRef JsPropertyIdRef;
typedef uintptr_t JsSourceContext;

typedef bool (WINAPI *JsThreadServiceCallback)(void (WINAPI *callback)(void *), void *callbackData);
typedef void (WINAPI *JsBeforeCollectCallback)(void *callbackState);
typedef void (WINAPI *JsObjectBeforeCollectCallback)(JsRef ref, void *callbackState);
typedef bool (WINAPI *JsMemoryAllocationCallback)(void *callbackState, JsMemoryEventType allocationEvent, size_t allocationSize);
typedef void (WINAPI *JsFinalizeCallback)(void *data);
typedef JsValueRef (WINAPI *JsNativeFunction)(JsValueRef callee, bool isConstructCall, JsValueRef *arguments, uint16_t argumentCount, void *callbackState);
typedef void (WINAPI *JsPromiseContinuationCallback)(JsValueRef task, void *callbackState);
typedef void (WINAPI *JsProjectionEnqueueCallback)(void (WINAPI *jsCallback)(void *), void *callbackState, void *context);
typedef bool (WINAPI *JsSerializedScriptLoadSourceCallback)(JsSourceContext sourceContext, const WCHAR **scriptBuffer);
typedef void (WINAPI *JsSerializedScriptUnloadCallback)(JsSourceContext sourceContext);

static int typed_array_elem_size(JsTypedArrayType t)
{
    switch (t) {
    case JsArrayTypeInt8:
    case JsArrayTypeUint8:
    case JsArrayTypeUint8Clamped: return 1;
    case JsArrayTypeInt16:
    case JsArrayTypeUint16:       return 2;
    case JsArrayTypeInt32:
    case JsArrayTypeUint32:
    case JsArrayTypeFloat32:      return 4;
    case JsArrayTypeFloat64:      return 8;
    default:                      return 0;
    }
}

struct JsRuntimeObj;
struct JsContextObj;
struct JsValueObj;
struct JsPropIdObj;

static constexpr uint32_t kJsRuntimeMagic = 0x4A535254u; /* 'JSRT' */
static constexpr uint32_t kJsContextMagic = 0x4A534358u; /* 'JSCX' */
static constexpr uint32_t kJsValueMagic   = 0x4A53564Cu; /* 'JSVL' */
static constexpr uint32_t kJsPropIdMagic  = 0x4A535049u; /* 'JSPI' */

struct JsPropSlot {
    JsValueObj *value = nullptr;
    bool writable     = true;
    bool enumerable   = true;
    bool configurable = true;
};

struct JsPropIdObj {
    uint32_t magic = kJsPropIdMagic;
    JsRuntimeObj *rt = nullptr;
    std::atomic<uint32_t> ext_ref{0};
    JsPropertyIdType id_type = JsPropertyIdTypeString;
    std::u16string name;
    WCHAR *guest_name = nullptr;
    JsValueObj *symbol = nullptr;

    ~JsPropIdObj() {
        if (guest_name) { tt_heap_free(guest_name); guest_name = nullptr; }
        magic = 0;
    }
};

struct JsValueObj {
    uint32_t magic = kJsValueMagic;
    JsRuntimeObj *rt = nullptr;
    JsContextObj *ctx = nullptr;
    JsValueType type = JsUndefined;
    std::atomic<uint32_t> ext_ref{0};

    bool bool_val = false;
    double num_val = 0.0;
    std::u16string str_val;
    WCHAR *guest_str = nullptr;

    /* Object / Array / Function / Error / Buffer / TypedArray / DataView */
    JsValueObj *prototype = nullptr;
    bool extensible = true;
    std::vector<JsPropIdObj *> prop_order;
    std::unordered_map<JsPropIdObj *, JsPropSlot> props;
    uint32_t array_len = 0;
    std::map<uint32_t, JsValueObj *> array_elems;

    /* Native / script function */
    JsNativeFunction native_fn = nullptr;
    void *native_state = nullptr;
    bool is_script_fn = false;
    std::u16string script_body;
    std::vector<std::u16string> script_params;
    std::u16string fn_name;

    /* External object / finalizer / before-collect */
    bool has_ext_data = false;
    void *ext_data = nullptr;
    JsFinalizeCallback finalize_cb = nullptr;
    void *finalize_state = nullptr;
    JsObjectBeforeCollectCallback before_collect_cb = nullptr;
    void *before_collect_state = nullptr;

    /* Indexed external data */
    bool has_idx_ext = false;
    void *idx_ext_data = nullptr;
    JsTypedArrayType idx_ext_type = JsArrayTypeUint8;
    uint32_t idx_ext_len = 0;

    /* ArrayBuffer / TypedArray / DataView */
    uint8_t *buf_ptr = nullptr;
    uint32_t buf_len = 0;
    bool buf_owned = false;
    JsValueObj *backing_ab = nullptr;
    uint32_t view_byte_offset = 0;
    uint32_t view_byte_length = 0;
    uint32_t typed_elem_len = 0;
    JsTypedArrayType typed_type = JsArrayTypeUint8;

    /* Symbol description */
    JsValueObj *symbol_desc = nullptr;

    /* Inspectable / COM wrapper */
    IUnknown *inspectable = nullptr;

    ~JsValueObj() {
        if (guest_str) { tt_heap_free(guest_str); guest_str = nullptr; }
        if (buf_owned && buf_ptr) { tt_heap_free(buf_ptr); buf_ptr = nullptr; }
        magic = 0;
    }
};

struct JsContextObj {
    uint32_t magic = kJsContextMagic;
    JsRuntimeObj *rt = nullptr;
    std::atomic<uint32_t> ext_ref{0};
    void *context_data = nullptr;

    JsValueObj *val_undef = nullptr;
    JsValueObj *val_null  = nullptr;
    JsValueObj *val_true  = nullptr;
    JsValueObj *val_false = nullptr;

    JsValueObj *obj_proto = nullptr;
    JsValueObj *arr_proto = nullptr;
    JsValueObj *fn_proto  = nullptr;
    JsValueObj *err_proto = nullptr;
    JsValueObj *global_obj = nullptr;

    bool has_exception = false;
    JsValueObj *exception = nullptr;

    bool debugging = false;
    bool profiling = false;
    bool enumerating_heap = false;
    IUnknown *profiler_cb = nullptr;
    uint32_t profiler_mask = 0;
    uint32_t profiler_ctx = 0;
    JsPromiseContinuationCallback promise_cb = nullptr;
    void *promise_state = nullptr;
    JsProjectionEnqueueCallback proj_cb = nullptr;
    void *proj_ctx = nullptr;
    std::vector<std::u16string> projected_namespaces;

    ~JsContextObj() { magic = 0; }
};

struct JsRuntimeObj {
    uint32_t magic = kJsRuntimeMagic;
    uint64_t gen = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    JsRuntimeAttributes attributes = JsRuntimeAttributeNone;
    JsThreadServiceCallback thread_service = nullptr;
    JsBeforeCollectCallback before_collect_cb = nullptr;
    void *before_collect_state = nullptr;
    JsMemoryAllocationCallback mem_cb = nullptr;
    void *mem_cb_state = nullptr;

    size_t mem_usage = 0;
    size_t mem_limit = (size_t)-1;
    bool exec_disabled = false;
    std::atomic<int> active_ctx_count{0};

    std::vector<JsContextObj *> contexts;
    std::vector<JsValueObj *> values;
    std::vector<JsPropIdObj *> prop_ids;
    std::unordered_map<std::u16string, JsPropIdObj *> str_prop_map;
    std::unordered_map<JsValueObj *, JsPropIdObj *> sym_prop_map;

    ~JsRuntimeObj() {
        pthread_mutex_destroy(&mu);
        magic = 0;
    }
};

struct JsState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<JsRuntimeObj *> runtimes;
    uint64_t next_rt_gen = 0;
    std::unordered_set<JsContextObj *> contexts;
    std::unordered_set<JsValueObj *> values;
    std::unordered_set<JsPropIdObj *> prop_ids;

    struct BgParseJob {
        DWORD cookie = 0;
        void *ctx = nullptr;
        void *info = nullptr;
        bool active = true;
    };
    std::unordered_map<DWORD, BgParseJob> bg_jobs;
    DWORD next_bg_cookie = 1;
    bool jit_server_init = false;
    HANDLE jit_server_proc = nullptr;
    uint32_t diag_dump_count = 0;

    ~JsState() { pthread_mutex_destroy(&mu); }
};

static JsState *g_js_state = nullptr;
static WINAPI __attribute__((noinline, cold)) JsState *js_state_init_slow()
{
    alignas(JsState) static unsigned char storage[sizeof(JsState)];
    static auto *s = new (storage) JsState();
    __atomic_store_n(&g_js_state, s, __ATOMIC_RELEASE);
    return s;
}
static inline JsState &js_state()
{
    JsState *s = __atomic_load_n(&g_js_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *js_state_init_slow();
}

static thread_local JsContextObj *t_js_cur_ctx = nullptr;

static bool is_valid_runtime(JsRuntimeHandle h, JsRuntimeObj **out)
{
    if (!h) return false;
    JsState &st = js_state();
    tt::SysvScopedLock lk(st.mu);
    auto *rt = (JsRuntimeObj *)h;
    if (st.runtimes.find(rt) == st.runtimes.end() || rt->magic != kJsRuntimeMagic) return false;
    *out = rt;
    return true;
}

template <bool Sysv = false>
static bool is_valid_context(JsContextRef ref, JsContextObj **out)
{
    if (!ref) return false;
    JsState &st = js_state();
    if constexpr (Sysv) {
        tt::SysvScopedLock lk(st.mu);
        auto *ctx = (JsContextObj *)ref;
        if (st.contexts.find(ctx) == st.contexts.end() || ctx->magic != kJsContextMagic) return false;
        *out = ctx;
        return true;
    } else {
        tt::ScopedLock lk(st.mu);
        auto *ctx = (JsContextObj *)ref;
        if (st.contexts.find(ctx) == st.contexts.end() || ctx->magic != kJsContextMagic) return false;
        *out = ctx;
        return true;
    }
}

static bool is_valid_value(JsValueRef ref, JsValueObj **out)
{
    if (!ref) return false;
    JsState &st = js_state();
    tt::SysvScopedLock lk(st.mu);
    auto *v = (JsValueObj *)ref;
    if (st.values.find(v) == st.values.end() || v->magic != kJsValueMagic) return false;
    *out = v;
    return true;
}

static bool is_valid_prop_id(JsPropertyIdRef ref, JsPropIdObj **out)
{
    if (!ref) return false;
    JsState &st = js_state();
    tt::SysvScopedLock lk(st.mu);
    auto *p = (JsPropIdObj *)ref;
    if (st.prop_ids.find(p) == st.prop_ids.end() || p->magic != kJsPropIdMagic) return false;
    *out = p;
    return true;
}

static void js_rt_unpin(void *p)
{
    if (p) static_cast<JsRuntimeObj *>(p)->active_ctx_count.fetch_sub(1);
}

struct JsRtPin {
    JsRuntimeObj *rt = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) JsRtPin() : undo((void *)nullptr, js_rt_unpin, true) {}
    void hold(JsRuntimeObj *r)
    {
        tt::NoStop ns;
        r->active_ctx_count.fetch_add(1);
        undo.held(r);
        rt = r;
    }
    void release()
    {
        if (!rt) return;
        tt::NoStop ns;
        JsRuntimeObj *r = rt;
        rt = nullptr;
        r->active_ctx_count.fetch_sub(1);
        undo.end();
    }
    __attribute__((always_inline)) ~JsRtPin() { release(); }
    JsRtPin(const JsRtPin &) = delete;
    JsRtPin &operator=(const JsRtPin &) = delete;
};

template <class T>
struct JsOwn {
    T *p = nullptr;
    tt::UnwindUndo undo;
    static void drop(void *q) { delete static_cast<T *>(q); }
    template <class... Args>
    __attribute__((always_inline)) explicit JsOwn(Args &&...args)
        : p(new (std::nothrow) T(std::forward<Args>(args)...)), undo(p, drop) {}
    __attribute__((always_inline)) ~JsOwn()
    {
        undo.end();
        delete p;
    }
    explicit operator bool() const { return p != nullptr; }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    JsOwn(const JsOwn &) = delete;
    JsOwn &operator=(const JsOwn &) = delete;
};

struct JsHeapBuf {
    void *p = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit JsHeapBuf(size_t sz, bool zero = false)
        : p(tt_heap_alloc(sz, zero)), undo(p, tt_heap_free) {}
    __attribute__((always_inline)) ~JsHeapBuf()
    {
        undo.end();
        if (p) tt_heap_free(p);
    }
    explicit operator bool() const { return p != nullptr; }
    JsHeapBuf(const JsHeapBuf &) = delete;
    JsHeapBuf &operator=(const JsHeapBuf &) = delete;
};

static JsErrorCode require_current_ctx(JsContextObj **out, bool allow_exception = false, JsRtPin *pin = nullptr)
{
    JsContextObj *ctx = t_js_cur_ctx;
    if (!ctx) return JsErrorNoCurrentContext;
    JsState &st = js_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.contexts.find(ctx) == st.contexts.end() || ctx->magic != kJsContextMagic) {
        t_js_cur_ctx = nullptr;
        return JsErrorNoCurrentContext;
    }
    if (!allow_exception && ctx->has_exception) return JsErrorInExceptionState;
    if (pin) pin->hold(ctx->rt);
    *out = ctx;
    return JsNoError;
}

static bool is_object_type(JsValueType t)
{
    return t == JsObject || t == JsFunction || t == JsError ||
           t == JsArray || t == JsArrayBuffer || t == JsTypedArray || t == JsDataView;
}

static bool js_account_alloc(JsRuntimeObj *rt, size_t bytes)
{
    if (!rt) return false;
    JsMemoryAllocationCallback cb = nullptr;
    void *cb_state = nullptr;
    bool over_limit = false;
    {
        tt::SysvScopedLock lk(rt->mu);
        if (rt->mem_limit != (size_t)-1 &&
            (bytes > rt->mem_limit || rt->mem_usage > rt->mem_limit - bytes))
            over_limit = true;
        cb = rt->mem_cb;
        cb_state = rt->mem_cb_state;
    }
    if (over_limit) {
        if (cb && tt_code_callable((const void *)cb)) {
            JsRtPin pin; pin.hold(rt);
            tt::AppCall ac; cb(cb_state, JsMemoryFailure, bytes);
        }
        return false;
    }
    if (cb && tt_code_callable((const void *)cb)) {
        bool allow = true;
        {
            JsRtPin pin; pin.hold(rt);
            tt::AppCall ac; allow = cb(cb_state, JsMemoryAllocate, bytes);
        }
        if (!allow) return false;
    }
    {
        tt::SysvScopedLock lk(rt->mu);
        if (rt->mem_limit != (size_t)-1 &&
            (bytes > rt->mem_limit || rt->mem_usage > rt->mem_limit - bytes)) {
            over_limit = true;
            cb = rt->mem_cb;
            cb_state = rt->mem_cb_state;
        } else if (bytes > (size_t)-1 - rt->mem_usage) {
            return false;
        } else {
            rt->mem_usage += bytes;
        }
    }
    if (over_limit) {
        if (cb && tt_code_callable((const void *)cb)) {
            JsRtPin pin; pin.hold(rt);
            tt::AppCall ac; cb(cb_state, JsMemoryFailure, bytes);
        }
        return false;
    }
    return true;
}

static void js_account_free(JsRuntimeObj *rt, size_t bytes)
{
    if (!rt || !bytes) return;
    JsMemoryAllocationCallback cb = nullptr;
    void *cb_state = nullptr;
    {
        tt::SysvScopedLock lk(rt->mu);
        rt->mem_usage = (rt->mem_usage > bytes) ? (rt->mem_usage - bytes) : 0;
        cb = rt->mem_cb;
        cb_state = rt->mem_cb_state;
    }
    if (cb && tt_code_callable((const void *)cb)) {
        JsRtPin pin; pin.hold(rt);
        tt::AppCall ac; cb(cb_state, JsMemoryFree, bytes);
    }
}

static JsValueObj *js_alloc_value(JsContextObj *ctx, JsValueType type)
{
    if (!ctx || !ctx->rt) return nullptr;
    if (!js_account_alloc(ctx->rt, sizeof(JsValueObj))) return nullptr;
    auto *v = new (std::nothrow) JsValueObj();
    if (!v) { js_account_free(ctx->rt, sizeof(JsValueObj)); return nullptr; }
    v->rt = ctx->rt;
    v->ctx = ctx;
    v->type = type;
    if (type == JsObject) v->prototype = ctx->obj_proto;
    else if (type == JsArray) v->prototype = ctx->arr_proto;
    else if (type == JsFunction) v->prototype = ctx->fn_proto;
    else if (type == JsError) v->prototype = ctx->err_proto;
    else if (is_object_type(type)) v->prototype = ctx->obj_proto;
    bool ok = false;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.values)) {
            st.values.insert(v);
            ok = true;
        }
    }
    if (!ok) {
        delete v;
        js_account_free(ctx->rt, sizeof(JsValueObj));
        return nullptr;
    }
    ok = false;
    {
        tt::SysvScopedLock lk(ctx->rt->mu);
        if (tt::try_vec_grow(ctx->rt->values, ctx->rt->values.size() + 1)) {
            ctx->rt->values.push_back(v);
            ok = true;
        }
    }
    if (!ok) {
        {
            JsState &st = js_state();
            tt::SysvScopedLock lk(st.mu);
            st.values.erase(v);
        }
        delete v;
        js_account_free(ctx->rt, sizeof(JsValueObj));
        return nullptr;
    }
    return v;
}

static WCHAR *js_ensure_guest_wstr(JsValueObj *v)
{
    if (!v) return nullptr;
    if (v->guest_str) return v->guest_str;
    size_t bytes = 0;
    if (!tt::checked_mul(v->str_val.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!p) return nullptr;
    if (!v->str_val.empty()) memcpy(p, v->str_val.data(), v->str_val.size() * sizeof(WCHAR));
    p[v->str_val.size()] = 0;
    v->guest_str = p;
    return p;
}

static JsPropIdObj *js_intern_prop_name(JsRuntimeObj *rt, std::u16string_view name_sv)
{
    if (!rt) return nullptr;
    std::u16string name(name_sv);
    {
        tt::SysvScopedLock lk(rt->mu);
        auto it = rt->str_prop_map.find(name);
        if (it != rt->str_prop_map.end()) return it->second;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(name.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *gname = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!gname) return nullptr;
    if (!name.empty()) memcpy(gname, name.data(), name.size() * sizeof(WCHAR));
    gname[name.size()] = 0;

    auto *p = new (std::nothrow) JsPropIdObj();
    if (!p) { tt_heap_free(gname); return nullptr; }
    p->rt = rt;
    p->id_type = JsPropertyIdTypeString;
    p->name = name;
    p->guest_name = gname;
    bool reg_ok = false;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.prop_ids)) {
            st.prop_ids.insert(p);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        delete p;
        return nullptr;
    }
    JsPropIdObj *existing = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock lk(rt->mu);
        auto it = rt->str_prop_map.find(name);
        if (it != rt->str_prop_map.end()) {
            existing = it->second;
        } else if (!tt::try_vec_grow(rt->prop_ids, rt->prop_ids.size() + 1) ||
                   !tt::try_hash_insert_probe(rt->str_prop_map, (name.size() + 1u) * sizeof(char16_t))) {
            oom = true;
        } else {
            rt->prop_ids.push_back(p);
            rt->str_prop_map.emplace(std::move(name), p);
        }
    }
    if (existing || oom) {
        {
            JsState &st = js_state();
            tt::SysvScopedLock lk(st.mu);
            st.prop_ids.erase(p);
        }
        delete p;
        return existing;
    }
    return p;
}

static JsPropIdObj *js_intern_prop_symbol(JsRuntimeObj *rt, JsValueObj *sym)
{
    if (!rt || !sym) return nullptr;
    {
        tt::SysvScopedLock lk(rt->mu);
        auto it = rt->sym_prop_map.find(sym);
        if (it != rt->sym_prop_map.end()) return it->second;
    }
    auto *p = new (std::nothrow) JsPropIdObj();
    if (!p) return nullptr;
    p->rt = rt;
    p->id_type = JsPropertyIdTypeSymbol;
    p->symbol = sym;
    bool reg_ok = false;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.prop_ids)) {
            st.prop_ids.insert(p);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        delete p;
        return nullptr;
    }
    JsPropIdObj *existing = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock lk(rt->mu);
        auto it = rt->sym_prop_map.find(sym);
        if (it != rt->sym_prop_map.end()) {
            existing = it->second;
        } else if (!tt::try_vec_grow(rt->prop_ids, rt->prop_ids.size() + 1) ||
                   !tt::try_hash_insert_probe(rt->sym_prop_map)) {
            oom = true;
        } else {
            rt->prop_ids.push_back(p);
            rt->sym_prop_map.emplace(sym, p);
        }
    }
    if (existing || oom) {
        {
            JsState &st = js_state();
            tt::SysvScopedLock lk(st.mu);
            st.prop_ids.erase(p);
        }
        delete p;
        return existing;
    }
    return p;
}

static JsValueObj *js_make_number(JsContextObj *ctx, double d)
{
    JsValueObj *v = js_alloc_value(ctx, JsNumber);
    if (v) v->num_val = d;
    return v;
}

static JsValueObj *js_make_string(JsContextObj *ctx, std::u16string_view s)
{
    JsValueObj *v = js_alloc_value(ctx, JsString);
    if (v) v->str_val.assign(s.data(), s.size());
    return v;
}

static bool js_to_bool_internal(JsValueObj *v)
{
    if (!v) return false;
    switch (v->type) {
    case JsUndefined:
    case JsNull:    return false;
    case JsBoolean: return v->bool_val;
    case JsNumber:  return v->num_val != 0.0 && !std::isnan(v->num_val);
    case JsString:  return !v->str_val.empty();
    default:        return true;
    }
}

static double js_to_number_internal(JsValueObj *v)
{
    if (!v) return std::numeric_limits<double>::quiet_NaN();
    switch (v->type) {
    case JsUndefined: return std::numeric_limits<double>::quiet_NaN();
    case JsNull:      return 0.0;
    case JsBoolean:   return v->bool_val ? 1.0 : 0.0;
    case JsNumber:    return v->num_val;
    case JsString: {
        std::string utf8 = tt_u16_to_utf8(v->str_val);
        const char *p = utf8.c_str();
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') return 0.0;
        char *end = nullptr;
        double d = strtod(p, &end);
        while (end && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) end++;
        if (end && *end == '\0') return d;
        return std::numeric_limits<double>::quiet_NaN();
    }
    default: return std::numeric_limits<double>::quiet_NaN();
    }
}

static std::u16string js_to_string_rec(JsValueObj *v, std::vector<JsValueObj *> &visiting, int depth, bool *oom = nullptr)
{
    (void)depth;
    if (!v) return u"undefined";
    if (tt_stack_ends(65536)) return u"";
    switch (v->type) {
    case JsUndefined: return u"undefined";
    case JsNull:      return u"null";
    case JsBoolean:   return v->bool_val ? u"true" : u"false";
    case JsString:    return v->str_val;
    case JsNumber: {
        if (std::isnan(v->num_val)) return u"NaN";
        if (std::isinf(v->num_val)) return v->num_val < 0 ? u"-Infinity" : u"Infinity";
        if (v->num_val == 0.0) return u"0";
        char buf[64];
        double iv = 0.0;
        if (std::modf(v->num_val, &iv) == 0.0 && fabs(v->num_val) < 1e15) {
            snprintf(buf, sizeof(buf), "%.0f", v->num_val);
        } else {
            snprintf(buf, sizeof(buf), "%.15g", v->num_val);
        }
        return tt_utf8_to_u16(buf);
    }
    case JsSymbol: return u"Symbol()";
    case JsFunction: return u"function () { [native code] }";
    case JsArray: {
        for (JsValueObj *p : visiting)
            if (p == v) return u"";
        visiting.push_back(v);
        if (v->array_len > 1u) {
            size_t min_bytes = 0, min_probe = 0;
            if (!tt::checked_mul((size_t)(v->array_len - 1u), sizeof(char16_t), &min_bytes) ||
                !tt::checked_add(min_bytes, sizeof(char16_t) + 64u, &min_probe) ||
                !tt::try_alloc_probe(min_probe)) {
                visiting.pop_back();
                if (oom) *oom = true;
                return u"";
            }
        }
        tt::TryBuf rbuf;
        static constexpr char16_t kComma = u',';
        bool failed = false;
        for (uint32_t i = 0; i < v->array_len; i++) {
            if (i && !rbuf.append(&kComma, sizeof(kComma))) { failed = true; break; }
            auto it = v->array_elems.find(i);
            if (it != v->array_elems.end() && it->second && it->second->type != JsUndefined && it->second->type != JsNull) {
                std::u16string el = js_to_string_rec(it->second, visiting, depth + 1, oom);
                if (oom && *oom) { failed = true; break; }
                size_t eb = 0;
                if (!el.empty() && (!tt::checked_mul(el.size(), sizeof(char16_t), &eb) || !rbuf.append(el.data(), eb))) {
                    failed = true;
                    break;
                }
            }
        }
        visiting.pop_back();
        if (failed) { if (oom) *oom = true; return u""; }
        std::u16string r;
        if (rbuf.size()) {
            size_t nch = rbuf.size() / sizeof(char16_t);
            size_t probe = 0;
            if (nch > r.max_size() || !tt::checked_add(rbuf.size(), sizeof(char16_t) + 64u, &probe) ||
                !tt::try_alloc_probe(probe)) {
                if (oom) *oom = true;
                return u"";
            }
            r.assign(reinterpret_cast<const char16_t *>(rbuf.data()), nch);
        }
        return r;
    }
    case JsError: {
        for (JsValueObj *p : visiting)
            if (p == v) return u"";
        visiting.push_back(v);
        JsPropIdObj *nm_id = js_intern_prop_name(v->rt, u"name");
        JsPropIdObj *msg_id = js_intern_prop_name(v->rt, u"message");
        std::u16string nm = u"Error", msg;
        auto it1 = v->props.find(nm_id);
        if (it1 != v->props.end() && it1->second.value) nm = js_to_string_rec(it1->second.value, visiting, depth + 1);
        auto it2 = v->props.find(msg_id);
        if (it2 != v->props.end() && it2->second.value) msg = js_to_string_rec(it2->second.value, visiting, depth + 1);
        visiting.pop_back();
        return msg.empty() ? nm : (nm + u": " + msg);
    }
    default: return u"[object Object]";
    }
}

static std::u16string js_to_string_internal(JsValueObj *v, bool *oom = nullptr)
{
    std::vector<JsValueObj *> visiting;
    return js_to_string_rec(v, visiting, 0, oom);
}

static bool js_parse_array_index(const std::u16string &s, uint32_t *out)
{
    if (s.empty() || s.size() > 10) return false;
    if (s.size() > 1 && s[0] == u'0') return false;
    uint64_t val = 0;
    for (char16_t c : s) {
        if (c < u'0' || c > u'9') return false;
        val = val * 10u + (uint64_t)(c - u'0');
        if (val >= 0xFFFFFFFFu) return false;
    }
    *out = (uint32_t)val;
    return true;
}

static bool js_obj_set_prop(JsValueObj *obj, JsPropIdObj *pid, JsValueObj *val)
{
    if (!obj || !pid || !val) return false;
    if (obj->type == JsArray && pid->id_type == JsPropertyIdTypeString) {
        if (pid->name == u"length") {
            double d = js_to_number_internal(val);
            if (!std::isnan(d) && d >= 0.0 && d <= (double)UINT32_MAX && floor(d) == d) {
                uint32_t new_len = (uint32_t)d;
                if (new_len < obj->array_len)
                    obj->array_elems.erase(obj->array_elems.lower_bound(new_len), obj->array_elems.end());
                obj->array_len = new_len;
            }
            return true;
        }
        uint32_t idx = 0;
        if (js_parse_array_index(pid->name, &idx)) {
            if (idx >= obj->array_len) obj->array_len = idx + 1u;
            obj->array_elems[idx] = val;
            return true;
        }
    }
    auto it = obj->props.find(pid);
    if (it != obj->props.end()) {
        if (!it->second.writable) return false;
        it->second.value = val;
        return true;
    }
    if (!obj->extensible) return false;
    JsPropSlot slot;
    slot.value = val;
    obj->props[pid] = slot;
    obj->prop_order.push_back(pid);
    return true;
}

static JsValueObj *js_obj_get_prop(JsContextObj *ctx, JsValueObj *obj, JsPropIdObj *pid)
{
    if (!ctx || !obj || !pid) return ctx ? ctx->val_undef : nullptr;
    if (obj->type == JsString && pid->id_type == JsPropertyIdTypeString && pid->name == u"length")
        return js_make_number(ctx, (double)obj->str_val.size());
    if (obj->type == JsArray && pid->id_type == JsPropertyIdTypeString) {
        if (pid->name == u"length") return js_make_number(ctx, (double)obj->array_len);
        uint32_t idx = 0;
        if (js_parse_array_index(pid->name, &idx)) {
            auto it = obj->array_elems.find(idx);
            if (it != obj->array_elems.end() && it->second) return it->second;
            return ctx->val_undef;
        }
    }
    if ((obj->type == JsArrayBuffer || obj->type == JsDataView) &&
        pid->id_type == JsPropertyIdTypeString && pid->name == u"byteLength") {
        uint32_t bl = (obj->type == JsArrayBuffer) ? obj->buf_len : obj->view_byte_length;
        return js_make_number(ctx, (double)bl);
    }
    if (obj->type == JsTypedArray && pid->id_type == JsPropertyIdTypeString) {
        if (pid->name == u"length") return js_make_number(ctx, (double)obj->typed_elem_len);
        if (pid->name == u"byteLength") return js_make_number(ctx, (double)obj->view_byte_length);
        if (pid->name == u"byteOffset") return js_make_number(ctx, (double)obj->view_byte_offset);
    }
    JsValueObj *cur = obj, *tort = obj;
    bool step = false;
    while (cur) {
        auto it = cur->props.find(pid);
        if (it != cur->props.end() && it->second.value) return it->second.value;
        cur = cur->prototype;
        if (step && tort) tort = tort->prototype;
        step = !step;
        if (cur && cur == tort) break;
    }
    return ctx->val_undef;
}

static bool js_obj_has_prop(JsValueObj *obj, JsPropIdObj *pid)
{
    if (!obj || !pid) return false;
    if (obj->type == JsArray && pid->id_type == JsPropertyIdTypeString) {
        if (pid->name == u"length") return true;
        uint32_t idx = 0;
        if (js_parse_array_index(pid->name, &idx)) {
            auto it = obj->array_elems.find(idx);
            return it != obj->array_elems.end() && it->second != nullptr;
        }
    }
    JsValueObj *cur = obj, *tort = obj;
    bool step = false;
    while (cur) {
        if (cur->props.find(pid) != cur->props.end()) return true;
        cur = cur->prototype;
        if (step && tort) tort = tort->prototype;
        step = !step;
        if (cur && cur == tort) break;
    }
    return false;
}

static bool js_strict_equals_internal(JsValueObj *a, JsValueObj *b)
{
    if (!a || !b) return false;
    if (a->type != b->type) return false;
    switch (a->type) {
    case JsUndefined:
    case JsNull:    return true;
    case JsBoolean: return a->bool_val == b->bool_val;
    case JsNumber:  return a->num_val == b->num_val; /* NaN != NaN */
    case JsString:  return a->str_val == b->str_val;
    default:        return a == b;
    }
}

static bool js_equals_internal(JsValueObj *a, JsValueObj *b)
{
    if (!a || !b) return false;
    if (a->type == b->type) return js_strict_equals_internal(a, b);
    if ((a->type == JsNull && b->type == JsUndefined) ||
        (a->type == JsUndefined && b->type == JsNull)) return true;
    if ((a->type == JsNumber && b->type == JsString) ||
        (a->type == JsString && b->type == JsNumber) ||
        a->type == JsBoolean || b->type == JsBoolean) {
        return js_to_number_internal(a) == js_to_number_internal(b);
    }
    return false;
}

static JsValueObj *js_make_error_obj(JsContextObj *ctx, std::u16string_view err_name, JsValueObj *msg_val)
{
    JsValueObj *err = js_alloc_value(ctx, JsError);
    if (!err) return nullptr;
    JsPropIdObj *nm_id = js_intern_prop_name(ctx->rt, u"name");
    JsPropIdObj *msg_id = js_intern_prop_name(ctx->rt, u"message");
    if (nm_id) {
        if (JsValueObj *nv = js_make_string(ctx, err_name)) js_obj_set_prop(err, nm_id, nv);
    }
    if (msg_id) {
        JsOwn<std::u16string> ms(msg_val ? js_to_string_internal(msg_val) : std::u16string());
        if (ms) {
            if (JsValueObj *mv = js_make_string(ctx, *ms)) js_obj_set_prop(err, msg_id, mv);
        }
    }
    return err;
}

/* Forward declaration for recursive script execution + function invocation */
static JsErrorCode js_invoke_fn(JsContextObj *ctx, JsValueObj *fn, bool is_construct,
                                JsValueObj **argv, uint16_t argc, JsValueObj **out_res,
                                int call_depth = 0);

/* ---- Compact Recursive-Descent JS Evaluator ---- */
struct JsEval {
    JsContextObj *ctx = nullptr;
    std::u16string src;
    size_t pos = 0;
    size_t last_ws_end = (size_t)-1;
    bool ws_crossed_nl = false;
    JsErrorCode err = JsNoError;
    bool returning = false;
    JsValueObj *ret_val = nullptr;
    std::vector<std::unordered_map<std::u16string, JsValueObj *>> scopes;
    int depth = 0;

    JsValueObj *chk(JsValueObj *v) {
        if (!v) {
            if (err == JsNoError) err = JsErrorOutOfMemory;
            return ctx->val_undef;
        }
        return v;
    }

    static bool is_line_term(char16_t c) {
        return c == u'\n' || c == u'\r' || c == 0x2028u || c == 0x2029u;
    }

    void skip_ws() {
        if (pos != last_ws_end) ws_crossed_nl = false;
        while (pos < src.size()) {
            char16_t c = src[pos];
            if (c == u' ' || c == u'\t' || c == u'\v' || c == u'\f') { pos++; continue; }
            if (is_line_term(c)) { ws_crossed_nl = true; pos++; continue; }
            if (c == u'/' && pos + 1 < src.size() && src[pos + 1] == u'/') {
                pos += 2;
                while (pos < src.size() && !is_line_term(src[pos])) pos++;
                continue;
            }
            if (c == u'/' && pos + 1 < src.size() && src[pos + 1] == u'*') {
                pos += 2;
                while (pos + 1 < src.size() && !(src[pos] == u'*' && src[pos + 1] == u'/')) {
                    if (is_line_term(src[pos])) ws_crossed_nl = true;
                    pos++;
                }
                if (pos + 1 < src.size()) pos += 2;
                else { err = JsErrorScriptCompile; pos = src.size(); }
                continue;
            }
            break;
        }
        last_ws_end = pos;
    }

    /* ECMAScript ASI: statements must end with ';', EOF, '}', or a crossed LineTerminator. */
    bool expect_stmt_end() {
        skip_ws();
        if (err != JsNoError) return false;
        if (pos < src.size() && src[pos] == u';') { pos++; return true; }
        if (pos >= src.size() || src[pos] == u'}' || ws_crossed_nl) return true;
        err = JsErrorScriptCompile;
        return false;
    }

    bool match(const char16_t *lit) {
        skip_ws();
        size_t n = 0;
        while (lit[n]) n++;
        if (pos + n > src.size()) return false;
        for (size_t i = 0; i < n; i++) if (src[pos + i] != lit[i]) return false;
        pos += n;
        return true;
    }

    static bool is_id_start(char16_t c) {
        return (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || c == u'_' || c == u'$';
    }
    static bool is_id_part(char16_t c) {
        return is_id_start(c) || (c >= u'0' && c <= u'9');
    }

    bool match_kw(const char16_t *kw) {
        skip_ws();
        size_t n = 0;
        while (kw[n]) n++;
        if (pos + n > src.size()) return false;
        for (size_t i = 0; i < n; i++) if (src[pos + i] != kw[i]) return false;
        if (pos + n < src.size() && is_id_part(src[pos + n])) return false;
        pos += n;
        return true;
    }

    bool read_ident(std::u16string_view *out) {
        skip_ws();
        if (pos >= src.size() || !is_id_start(src[pos])) return false;
        size_t start = pos++;
        while (pos < src.size() && is_id_part(src[pos])) pos++;
        *out = std::u16string_view(src.data() + start, pos - start);
        return true;
    }

    bool read_string(std::u16string *out) {
        skip_ws();
        if (pos >= src.size() || (src[pos] != u'"' && src[pos] != u'\'')) return false;
        char16_t q = src[pos++];
        out->clear();
        while (pos < src.size() && src[pos] != q) {
            char16_t c = src[pos++];
            if (c == u'\\' && pos < src.size()) {
                char16_t e = src[pos++];
                if (e == u'n') out->push_back(u'\n');
                else if (e == u'r') out->push_back(u'\r');
                else if (e == u't') out->push_back(u'\t');
                else out->push_back(e);
            } else {
                out->push_back(c);
            }
        }
        if (pos >= src.size() || src[pos] != q) { err = JsErrorScriptCompile; return false; }
        pos++;
        return true;
    }

    JsValueObj *lookup_var(std::u16string_view name) {
        JsPropIdObj *pid = nullptr;
        {
            std::u16string key(name);
            for (int i = (int)scopes.size() - 1; i >= 0; i--) {
                auto it = scopes[i].find(key);
                if (it != scopes[i].end()) return it->second ? it->second : ctx->val_undef;
            }
            pid = js_intern_prop_name(ctx->rt, key);
        }
        if (!pid) { err = JsErrorOutOfMemory; return ctx->val_undef; }
        return chk(js_obj_get_prop(ctx, ctx->global_obj, pid));
    }

    void assign_var(std::u16string_view name, JsValueObj *val, bool declare_local) {
        if (!val) val = ctx->val_undef;
        std::u16string key(name);
        if (declare_local && !scopes.empty()) {
            scopes.back()[std::move(key)] = val;
            return;
        }
        for (int i = (int)scopes.size() - 1; i >= 0; i--) {
            auto it = scopes[i].find(key);
            if (it != scopes[i].end()) { it->second = val; return; }
        }
        JsPropIdObj *pid = js_intern_prop_name(ctx->rt, key);
        if (!pid) { err = JsErrorOutOfMemory; return; }
        js_obj_set_prop(ctx->global_obj, pid, val);
    }

    JsValueObj *eval_program() {
        JsValueObj *last = ctx->val_undef;
        while (err == JsNoError && !returning) {
            skip_ws();
            if (pos >= src.size()) break;
            last = eval_stmt();
        }
        if (err == JsErrorScriptCompile && !ctx->has_exception) {
            ctx->has_exception = true;
            JsValueObj *eobj = js_make_error_obj(ctx, u"SyntaxError", js_make_string(ctx, u"Syntax error"));
            ctx->exception = eobj ? eobj : ctx->val_undef;
        }
        return returning && ret_val ? ret_val : last;
    }

    JsValueObj *eval_block() {
        JsValueObj *last = ctx->val_undef;
        if (!match(u"{")) { err = JsErrorScriptCompile; return ctx->val_undef; }
        while (err == JsNoError && !returning) {
            skip_ws();
            if (pos >= src.size()) { err = JsErrorScriptCompile; break; }
            if (src[pos] == u'}') { pos++; break; }
            last = eval_stmt();
        }
        return last;
    }

    void skip_balanced(char16_t open_c, char16_t close_c) {
        int d = 0;
        while (pos < src.size()) {
            char16_t c = src[pos++];
            if (c == u'"' || c == u'\'') {
                while (pos < src.size() && src[pos] != c) {
                    if (src[pos] == u'\\') pos++;
                    if (pos < src.size()) pos++;
                }
                if (pos < src.size()) pos++;
                continue;
            }
            if (c == open_c) d++;
            else if (c == close_c) { if (--d <= 0) return; }
        }
        err = JsErrorScriptCompile;
    }

    JsValueObj *eval_stmt() {
        if (tt_stack_ends(65536)) { err = JsErrorScriptException; return ctx->val_undef; }
        ++depth;
        struct Guard { int &d; ~Guard() { d--; } } g{depth};
        if (ctx->rt->exec_disabled) { err = JsErrorScriptTerminated; return ctx->val_undef; }
        skip_ws();
        if (pos >= src.size()) return ctx->val_undef;
        if (src[pos] == u';') { pos++; return ctx->val_undef; }
        if (src[pos] == u'{') return eval_block();
        if (match_kw(u"var") || match_kw(u"let") || match_kw(u"const")) {
            do {
                std::u16string_view nm;
                if (!read_ident(&nm)) { err = JsErrorScriptCompile; return ctx->val_undef; }
                JsValueObj *v = ctx->val_undef;
                if (match(u"=")) v = eval_expr();
                if (err != JsNoError) return ctx->val_undef;
                assign_var(nm, v, !scopes.empty());
            } while (match(u","));
            expect_stmt_end();
            return ctx->val_undef;
        }
        if (match_kw(u"return")) {
            skip_ws();
            JsValueObj *v = ctx->val_undef;
            if (pos < src.size() && !ws_crossed_nl && src[pos] != u';' && src[pos] != u'}') v = eval_expr();
            if (err != JsNoError || !expect_stmt_end()) return ctx->val_undef;
            returning = true;
            ret_val = v;
            return v;
        }
        if (match_kw(u"throw")) {
            JsValueObj *v = eval_expr();
            if (err == JsNoError && expect_stmt_end()) {
                ctx->has_exception = true;
                ctx->exception = v ? v : ctx->val_undef;
                err = JsErrorScriptException;
            }
            return ctx->val_undef;
        }
        if (match_kw(u"if")) {
            if (!match(u"(")) { err = JsErrorScriptCompile; return ctx->val_undef; }
            JsValueObj *cond = eval_expr();
            if (!match(u")") || err != JsNoError) { if (err == JsNoError) err = JsErrorScriptCompile; return ctx->val_undef; }
            JsValueObj *r = ctx->val_undef;
            if (js_to_bool_internal(cond)) {
                r = eval_stmt();
                if (match_kw(u"else")) skip_stmt();
            } else {
                skip_stmt();
                if (match_kw(u"else")) r = eval_stmt();
            }
            return r;
        }
        if (match_kw(u"while")) {
            if (!match(u"(")) { err = JsErrorScriptCompile; return ctx->val_undef; }
            size_t cond_pos = pos;
            int iters = 0;
            JsValueObj *last = ctx->val_undef;
            while (err == JsNoError && !returning && iters++ < 100000) {
                pos = cond_pos;
                JsValueObj *cond = eval_expr();
                if (!match(u")") || err != JsNoError) { if (err == JsNoError) err = JsErrorScriptCompile; return ctx->val_undef; }
                if (!js_to_bool_internal(cond)) { skip_stmt(); break; }
                last = eval_stmt();
            }
            return last;
        }
        if (match_kw(u"function")) {
            JsValueObj *fn = parse_fn_literal(true);
            return fn ? fn : ctx->val_undef;
        }
        if (match_kw(u"try")) {
            size_t save_pos = pos;
            (void)save_pos;
            JsValueObj *r = eval_block();
            if (err == JsErrorScriptException && ctx->has_exception) {
                JsValueObj *ex = ctx->exception;
                ctx->has_exception = false;
                ctx->exception = nullptr;
                err = JsNoError;
                if (match_kw(u"catch")) {
                    std::u16string_view en;
                    if (match(u"(")) { read_ident(&en); match(u")"); }
                    scopes.emplace_back();
                    if (!en.empty()) scopes.back()[std::u16string(en)] = ex;
                    r = eval_block();
                    scopes.pop_back();
                }
            } else if (match_kw(u"catch")) {
                if (match(u"(")) { std::u16string_view dummy; read_ident(&dummy); match(u")"); }
                skip_stmt();
            }
            if (match_kw(u"finally")) eval_block();
            return r;
        }
        JsValueObj *v = eval_expr();
        if (err == JsNoError) expect_stmt_end();
        return v;
    }

    void skip_stmt() {
        skip_ws();
        if (pos >= src.size()) return;
        if (src[pos] == u'{') { skip_balanced(u'{', u'}'); return; }
        while (pos < src.size() && src[pos] != u';' && src[pos] != u'}') {
            if (src[pos] == u'(') skip_balanced(u'(', u')');
            else if (src[pos] == u'{') { skip_balanced(u'{', u'}'); return; }
            else pos++;
        }
        if (pos < src.size() && src[pos] == u';') pos++;
    }

    JsValueObj *parse_fn_literal(bool bind_name) {
        std::u16string_view nm;
        read_ident(&nm);
        if (!match(u"(")) { err = JsErrorScriptCompile; return nullptr; }
        JsOwn<std::vector<std::u16string>> params;
        if (!params) { err = JsErrorOutOfMemory; return nullptr; }
        skip_ws();
        if (pos < src.size() && src[pos] != u')') {
            do {
                std::u16string_view p;
                if (!read_ident(&p)) { err = JsErrorScriptCompile; return nullptr; }
                params->emplace_back(p);
            } while (match(u","));
        }
        if (!match(u")")) { err = JsErrorScriptCompile; return nullptr; }
        skip_ws();
        if (pos >= src.size() || src[pos] != u'{') { err = JsErrorScriptCompile; return nullptr; }
        size_t body_start = pos + 1;
        skip_balanced(u'{', u'}');
        if (err != JsNoError) return nullptr;
        size_t body_end = pos - 1;
        JsValueObj *fn = js_alloc_value(ctx, JsFunction);
        if (!fn) { err = JsErrorOutOfMemory; return nullptr; }
        fn->is_script_fn = true;
        fn->fn_name.assign(nm.data(), nm.size());
        fn->script_params = std::move(*params);
        fn->script_body = src.substr(body_start, body_end - body_start);
        if (bind_name && !nm.empty()) assign_var(nm, fn, !scopes.empty());
        return fn;
    }

    JsValueObj *eval_expr() { return eval_assign(); }

    JsValueObj *eval_assign() {
        if (tt_stack_ends(65536)) { err = JsErrorScriptException; return ctx->val_undef; }
        ++depth;
        struct Guard { int &d; ~Guard() { d--; } } g{depth};
        size_t save = pos;
        std::u16string_view nm;
        if (read_ident(&nm)) {
            skip_ws();
            if (pos < src.size() && src[pos] == u'=' && (pos + 1 >= src.size() || src[pos + 1] != u'=')) {
                pos++;
                JsValueObj *rhs = eval_assign();
                if (err == JsNoError) assign_var(nm, rhs, false);
                return rhs;
            }
            if (pos + 1 < src.size() && (src[pos] == u'+' || src[pos] == u'-') && src[pos + 1] == u'=') {
                char16_t op = src[pos];
                pos += 2;
                JsValueObj *cur = lookup_var(nm);
                if (err != JsNoError) return ctx->val_undef;
                JsValueObj *rhs = eval_assign();
                if (err != JsNoError) return ctx->val_undef;
                if (!cur) cur = ctx->val_undef;
                if (!rhs) rhs = ctx->val_undef;
                JsValueObj *res = nullptr;
                if (op == u'+' && (cur->type == JsString || rhs->type == JsString)) {
                    JsOwn<std::u16string> cat(js_to_string_internal(cur) + js_to_string_internal(rhs));
                    if (!cat) { err = JsErrorOutOfMemory; return ctx->val_undef; }
                    res = chk(js_make_string(ctx, *cat));
                } else {
                    res = chk(js_make_number(ctx, op == u'+' ? (js_to_number_internal(cur) + js_to_number_internal(rhs))
                                                             : (js_to_number_internal(cur) - js_to_number_internal(rhs))));
                }
                if (err == JsNoError) assign_var(nm, res, false);
                return res;
            }
        }
        pos = save;
        last_ws_end = (size_t)-1;
        ws_crossed_nl = false;
        JsValueObj *lhs = eval_ternary();
        return lhs;
    }

    JsValueObj *eval_ternary() {
        JsValueObj *c = eval_or();
        if (err == JsNoError && match(u"?")) {
            JsValueObj *t = eval_assign();
            if (err != JsNoError) return ctx->val_undef;
            if (!match(u":")) { err = JsErrorScriptCompile; return ctx->val_undef; }
            JsValueObj *f = eval_assign();
            return js_to_bool_internal(c) ? t : f;
        }
        return c;
    }

    JsValueObj *eval_or() {
        JsValueObj *l = eval_and();
        while (err == JsNoError && match(u"||")) {
            JsValueObj *r = eval_and();
            l = js_to_bool_internal(l) ? l : r;
        }
        return l;
    }

    JsValueObj *eval_and() {
        JsValueObj *l = eval_eq();
        while (err == JsNoError && match(u"&&")) {
            JsValueObj *r = eval_eq();
            l = js_to_bool_internal(l) ? r : l;
        }
        return l;
    }

    JsValueObj *eval_eq() {
        JsValueObj *l = eval_rel();
        while (err == JsNoError) {
            if (match(u"===")) { JsValueObj *r = eval_rel(); l = js_strict_equals_internal(l, r) ? ctx->val_true : ctx->val_false; }
            else if (match(u"!==")) { JsValueObj *r = eval_rel(); l = js_strict_equals_internal(l, r) ? ctx->val_false : ctx->val_true; }
            else if (match(u"==")) { JsValueObj *r = eval_rel(); l = js_equals_internal(l, r) ? ctx->val_true : ctx->val_false; }
            else if (match(u"!=")) { JsValueObj *r = eval_rel(); l = js_equals_internal(l, r) ? ctx->val_false : ctx->val_true; }
            else break;
        }
        return l;
    }

    JsValueObj *eval_rel() {
        JsValueObj *l = eval_add();
        while (err == JsNoError) {
            if (match(u"<=")) { JsValueObj *r = eval_add(); l = (js_to_number_internal(l) <= js_to_number_internal(r)) ? ctx->val_true : ctx->val_false; }
            else if (match(u">=")) { JsValueObj *r = eval_add(); l = (js_to_number_internal(l) >= js_to_number_internal(r)) ? ctx->val_true : ctx->val_false; }
            else if (match(u"<")) { JsValueObj *r = eval_add(); l = (js_to_number_internal(l) < js_to_number_internal(r)) ? ctx->val_true : ctx->val_false; }
            else if (match(u">")) { JsValueObj *r = eval_add(); l = (js_to_number_internal(l) > js_to_number_internal(r)) ? ctx->val_true : ctx->val_false; }
            else break;
        }
        return l;
    }

    JsValueObj *eval_add() {
        JsValueObj *l = eval_mul();
        while (err == JsNoError) {
            skip_ws();
            if (pos < src.size() && src[pos] == u'+' && (pos + 1 >= src.size() || (src[pos + 1] != u'+' && src[pos + 1] != u'='))) {
                pos++;
                JsValueObj *r = eval_mul();
                if (err != JsNoError) return ctx->val_undef;
                if (!l) l = ctx->val_undef;
                if (!r) r = ctx->val_undef;
                if (l->type == JsString || r->type == JsString) {
                    JsOwn<std::u16string> cat(js_to_string_internal(l) + js_to_string_internal(r));
                    if (!cat) { err = JsErrorOutOfMemory; return ctx->val_undef; }
                    l = chk(js_make_string(ctx, *cat));
                } else
                    l = chk(js_make_number(ctx, js_to_number_internal(l) + js_to_number_internal(r)));
            } else if (pos < src.size() && src[pos] == u'-' && (pos + 1 >= src.size() || (src[pos + 1] != u'-' && src[pos + 1] != u'='))) {
                pos++;
                JsValueObj *r = eval_mul();
                if (err != JsNoError) return ctx->val_undef;
                l = chk(js_make_number(ctx, js_to_number_internal(l) - js_to_number_internal(r)));
            } else break;
        }
        return l;
    }

    JsValueObj *eval_mul() {
        JsValueObj *l = eval_unary();
        while (err == JsNoError) {
            if (match(u"*")) { JsValueObj *r = eval_unary(); if (err != JsNoError) return ctx->val_undef; l = chk(js_make_number(ctx, js_to_number_internal(l) * js_to_number_internal(r))); }
            else if (match(u"/")) { JsValueObj *r = eval_unary(); if (err != JsNoError) return ctx->val_undef; l = chk(js_make_number(ctx, js_to_number_internal(l) / js_to_number_internal(r))); }
            else if (match(u"%")) { JsValueObj *r = eval_unary(); if (err != JsNoError) return ctx->val_undef; l = chk(js_make_number(ctx, fmod(js_to_number_internal(l), js_to_number_internal(r)))); }
            else break;
        }
        return l;
    }

    JsValueObj *eval_unary() {
        if (tt_stack_ends(65536)) { err = JsErrorScriptException; return ctx->val_undef; }
        ++depth;
        struct Guard { int &d; ~Guard() { d--; } } g{depth};
        if (match_kw(u"typeof")) {
            JsValueObj *v = eval_unary();
            if (err != JsNoError) return ctx->val_undef;
            const char16_t *ts = u"object";
            if (!v || v->type == JsUndefined) ts = u"undefined";
            else if (v->type == JsBoolean) ts = u"boolean";
            else if (v->type == JsNumber) ts = u"number";
            else if (v->type == JsString) ts = u"string";
            else if (v->type == JsFunction) ts = u"function";
            else if (v->type == JsSymbol) ts = u"symbol";
            return chk(js_make_string(ctx, ts));
        }
        if (match(u"!")) { JsValueObj *v = eval_unary(); if (err != JsNoError) return ctx->val_undef; return js_to_bool_internal(v) ? ctx->val_false : ctx->val_true; }
        if (match(u"-")) { JsValueObj *v = eval_unary(); if (err != JsNoError) return ctx->val_undef; return chk(js_make_number(ctx, -js_to_number_internal(v))); }
        if (match(u"+")) { JsValueObj *v = eval_unary(); if (err != JsNoError) return ctx->val_undef; return chk(js_make_number(ctx, js_to_number_internal(v))); }
        if (match_kw(u"new")) {
            std::u16string_view nm;
            if (read_ident(&nm) && (nm == u"Error" || nm == u"TypeError" || nm == u"RangeError" ||
                                    nm == u"ReferenceError" || nm == u"SyntaxError" || nm == u"URIError")) {
                JsValueObj *msg = nullptr;
                if (match(u"(")) {
                    skip_ws();
                    if (pos < src.size() && src[pos] != u')') msg = eval_expr();
                    match(u")");
                }
                if (err != JsNoError) return ctx->val_undef;
                return chk(js_make_error_obj(ctx, nm, msg));
            }
            JsValueObj *ctor = lookup_var(nm);
            if (err != JsNoError) return ctx->val_undef;
            JsOwn<std::vector<JsValueObj *>> args;
            if (!args) { err = JsErrorOutOfMemory; return ctx->val_undef; }
            args->push_back(ctx->val_undef);
            if (match(u"(")) {
                skip_ws();
                if (pos < src.size() && src[pos] != u')') {
                    do { args->push_back(eval_expr()); } while (err == JsNoError && match(u","));
                }
                match(u")");
            }
            if (err != JsNoError) return ctx->val_undef;
            JsValueObj *res = ctx->val_undef;
            if (ctor && ctor->type == JsFunction)
                err = js_invoke_fn(ctx, ctor, true, args->data(), (uint16_t)args->size(), &res, depth + 1);
            return res;
        }
        return eval_postfix();
    }

    JsValueObj *eval_postfix() {
        JsValueObj *v = eval_primary();
        JsValueObj *this_obj = ctx->global_obj;
        while (err == JsNoError) {
            skip_ws();
            if (pos < src.size() && src[pos] == u'.') {
                pos++;
                std::u16string_view prop;
                if (!read_ident(&prop)) { err = JsErrorScriptCompile; return ctx->val_undef; }
                JsPropIdObj *pid = js_intern_prop_name(ctx->rt, prop);
                if (!pid) { err = JsErrorOutOfMemory; return ctx->val_undef; }
                skip_ws();
                if (pos < src.size() && src[pos] == u'=' && (pos + 1 >= src.size() || src[pos + 1] != u'=')) {
                    pos++;
                    JsValueObj *rhs = eval_assign();
                    if (err == JsNoError && v && is_object_type(v->type)) js_obj_set_prop(v, pid, rhs);
                    return rhs;
                }
                this_obj = v;
                v = chk(js_obj_get_prop(ctx, v, pid));
            } else if (pos < src.size() && src[pos] == u'[') {
                pos++;
                JsValueObj *idx = eval_expr();
                if (err != JsNoError) return ctx->val_undef;
                if (!match(u"]")) { err = JsErrorScriptCompile; return ctx->val_undef; }
                JsPropIdObj *pid = js_intern_prop_name(ctx->rt, js_to_string_internal(idx));
                if (!pid) { err = JsErrorOutOfMemory; return ctx->val_undef; }
                skip_ws();
                if (pos < src.size() && src[pos] == u'=' && (pos + 1 >= src.size() || src[pos + 1] != u'=')) {
                    pos++;
                    JsValueObj *rhs = eval_assign();
                    if (err == JsNoError && v && is_object_type(v->type)) js_obj_set_prop(v, pid, rhs);
                    return rhs;
                }
                this_obj = v;
                v = chk(js_obj_get_prop(ctx, v, pid));
            } else if (pos < src.size() && src[pos] == u'(') {
                pos++;
                JsOwn<std::vector<JsValueObj *>> args;
                if (!args) { err = JsErrorOutOfMemory; return ctx->val_undef; }
                args->push_back(this_obj ? this_obj : ctx->global_obj);
                skip_ws();
                if (pos < src.size() && src[pos] != u')') {
                    do { args->push_back(eval_expr()); } while (err == JsNoError && match(u","));
                }
                if (err != JsNoError) return ctx->val_undef;
                if (!match(u")")) { err = JsErrorScriptCompile; return ctx->val_undef; }
                if (!v || v->type != JsFunction) {
                    ctx->has_exception = true;
                    JsValueObj *eobj = js_make_error_obj(ctx, u"TypeError", js_make_string(ctx, u"Function expected"));
                    ctx->exception = eobj ? eobj : ctx->val_undef;
                    err = JsErrorScriptException;
                    return ctx->val_undef;
                }
                JsValueObj *res = ctx->val_undef;
                err = js_invoke_fn(ctx, v, false, args->data(), (uint16_t)args->size(), &res, depth + 1);
                v = res;
                this_obj = ctx->global_obj;
            } else {
                break;
            }
        }
        return v;
    }

    JsValueObj *eval_primary() {
        if (tt_stack_ends(65536)) { err = JsErrorScriptException; return ctx->val_undef; }
        ++depth;
        struct Guard { int &d; ~Guard() { d--; } } g{depth};
        skip_ws();
        if (pos >= src.size()) { err = JsErrorScriptCompile; return ctx->val_undef; }
        if (match(u"(")) {
            JsValueObj *v = eval_expr();
            if (err == JsNoError && !match(u")")) err = JsErrorScriptCompile;
            return v;
        }
        if (src[pos] == u'"' || src[pos] == u'\'') {
            JsOwn<std::u16string> s;
            if (!s) { err = JsErrorOutOfMemory; return ctx->val_undef; }
            if (!read_string(s.p)) return ctx->val_undef;
            return chk(js_make_string(ctx, *s));
        }
        if (src[pos] == u'[') {
            pos++;
            JsValueObj *arr = js_alloc_value(ctx, JsArray);
            if (!arr) { err = JsErrorOutOfMemory; return ctx->val_undef; }
            skip_ws();
            if (pos < src.size() && src[pos] != u']') {
                do {
                    JsValueObj *el = eval_expr();
                    arr->array_elems[arr->array_len++] = el;
                } while (err == JsNoError && match(u","));
            }
            if (err == JsNoError && !match(u"]")) err = JsErrorScriptCompile;
            return arr;
        }
        if (src[pos] == u'{') {
            pos++;
            JsValueObj *obj = js_alloc_value(ctx, JsObject);
            if (!obj) { err = JsErrorOutOfMemory; return ctx->val_undef; }
            skip_ws();
            JsOwn<std::u16string> key;
            if (!key) { err = JsErrorOutOfMemory; return ctx->val_undef; }
            while (err == JsNoError && pos < src.size() && src[pos] != u'}') {
                if (src[pos] == u'"' || src[pos] == u'\'') {
                    if (!read_string(key.p)) break;
                } else {
                    std::u16string_view kv;
                    if (!read_ident(&kv)) {
                        err = JsErrorScriptCompile;
                        break;
                    }
                    key->assign(kv.data(), kv.size());
                }
                if (!match(u":")) { err = JsErrorScriptCompile; break; }
                JsValueObj *val = eval_expr();
                if (err != JsNoError) break;
                JsPropIdObj *pid = js_intern_prop_name(ctx->rt, *key);
                if (!pid) { err = JsErrorOutOfMemory; break; }
                js_obj_set_prop(obj, pid, val);
                if (!match(u",")) break;
                skip_ws();
            }
            if (err == JsNoError && !match(u"}")) err = JsErrorScriptCompile;
            return obj;
        }
        if ((src[pos] >= u'0' && src[pos] <= u'9') || (src[pos] == u'.' && pos + 1 < src.size() && src[pos + 1] >= u'0' && src[pos + 1] <= u'9')) {
            size_t start = pos;
            if (src[pos] == u'0' && pos + 1 < src.size() && (src[pos + 1] == u'x' || src[pos + 1] == u'X')) {
                pos += 2;
                size_t hex_start = pos;
                while (pos < src.size() && src[pos] < 128u && isxdigit((unsigned char)src[pos])) pos++;
                if (pos == hex_start) { err = JsErrorScriptCompile; return ctx->val_undef; }
                double v = 0;
                {
                    std::string hex = tt_u16_to_utf8(src.substr(start, pos - start));
                    v = (double)strtoull(hex.c_str(), nullptr, 16);
                }
                return chk(js_make_number(ctx, v));
            }
            bool seen_dot = false;
            while (pos < src.size()) {
                if (src[pos] >= u'0' && src[pos] <= u'9') { pos++; }
                else if (src[pos] == u'.' && !seen_dot) { seen_dot = true; pos++; }
                else break;
            }
            if (pos < src.size() && (src[pos] == u'e' || src[pos] == u'E')) {
                pos++;
                if (pos < src.size() && (src[pos] == u'+' || src[pos] == u'-')) pos++;
                size_t exp_start = pos;
                while (pos < src.size() && src[pos] >= u'0' && src[pos] <= u'9') pos++;
                if (pos == exp_start) { err = JsErrorScriptCompile; return ctx->val_undef; }
            }
            double v = 0;
            {
                std::string num = tt_u16_to_utf8(src.substr(start, pos - start));
                v = strtod(num.c_str(), nullptr);
            }
            return chk(js_make_number(ctx, v));
        }
        if (match_kw(u"true"))      return ctx->val_true;
        if (match_kw(u"false"))     return ctx->val_false;
        if (match_kw(u"null"))      return ctx->val_null;
        if (match_kw(u"undefined")) return ctx->val_undef;
        if (match_kw(u"function"))  { JsValueObj *fn = parse_fn_literal(false); return fn ? fn : ctx->val_undef; }
        std::u16string_view id;
        if (read_ident(&id)) {
            if (id == u"NaN") return chk(js_make_number(ctx, std::numeric_limits<double>::quiet_NaN()));
            if (id == u"Infinity") return chk(js_make_number(ctx, std::numeric_limits<double>::infinity()));
            return lookup_var(id);
        }
        err = JsErrorScriptCompile;
        return ctx->val_undef;
    }
};

static JsErrorCode js_invoke_fn(JsContextObj *ctx, JsValueObj *fn, bool is_construct,
                                JsValueObj **argv, uint16_t argc, JsValueObj **out_res,
                                int call_depth)
{
    if (!ctx || !fn || fn->type != JsFunction) return JsErrorInvalidArgument;
    if (ctx->rt->exec_disabled) return JsErrorInDisabledState;
    if (ctx->has_exception) return JsErrorInExceptionState;
    if (tt_stack_ends(65536)) return JsErrorScriptException;

    if (fn->native_fn) {
        if (!tt_code_callable((const void *)fn->native_fn)) return JsErrorInvalidArgument;
        JsRtPin rt_pin;
        rt_pin.hold(ctx->rt);
        JsValueRef *gargs = nullptr;
        if (argc) {
            gargs = (JsValueRef *)tt_heap_alloc((size_t)argc * sizeof(JsValueRef), false);
            if (!gargs) return JsErrorOutOfMemory;
            for (uint16_t i = 0; i < argc; i++) gargs[i] = (JsValueRef)argv[i];
        }
        tt::UnwindUndo gargs_undo(gargs, tt_heap_free);
        JsValueRef rv = nullptr;
        {
            tt::AppCall ac;
            rv = fn->native_fn((JsValueRef)fn, is_construct, gargs, argc, fn->native_state);
        }
        gargs_undo.end();
        if (gargs) tt_heap_free(gargs);
        if (ctx->has_exception) return JsErrorScriptException;
        JsValueObj *ro = nullptr;
        if (rv && is_valid_value(rv, &ro)) *out_res = ro;
        else *out_res = ctx->val_undef;
        return JsNoError;
    }
    if (fn->is_script_fn) {
        JsOwn<JsEval> ev;
        if (!ev) return JsErrorOutOfMemory;
        ev->ctx = ctx;
        ev->depth = call_depth + 1;
        ev->src = fn->script_body;
        ev->scopes.emplace_back();
        if (argc > 0 && argv[0]) ev->scopes.back()[u"this"] = argv[0];
        for (size_t i = 0; i < fn->script_params.size(); i++) {
            JsValueObj *av = (i + 1u < argc && argv[i + 1u]) ? argv[i + 1u] : ctx->val_undef;
            ev->scopes.back()[fn->script_params[i]] = av;
        }
        JsValueObj *r = ev->eval_program();
        if (ev->err != JsNoError) return ev->err;
        *out_res = r ? r : ctx->val_undef;
        return JsNoError;
    }
    *out_res = ctx->val_undef;
    return JsNoError;
}

static bool js_syntax_check(const std::u16string &src)
{
    int paren = 0, brace = 0, brack = 0;
    for (size_t i = 0; i < src.size(); i++) {
        char16_t c = src[i];
        if (c == u'/' && i + 1 < src.size() && src[i + 1] == u'/') {
            while (i < src.size() && src[i] != u'\n') i++;
            continue;
        }
        if (c == u'/' && i + 1 < src.size() && src[i + 1] == u'*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == u'*' && src[i + 1] == u'/')) i++;
            if (i + 1 >= src.size()) return false;
            i++;
            continue;
        }
        if (c == u'"' || c == u'\'') {
            char16_t q = c;
            i++;
            while (i < src.size() && src[i] != q) {
                if (src[i] == u'\\') i++;
                i++;
            }
            if (i >= src.size()) return false;
            continue;
        }
        if (c == u'(') paren++;
        else if (c == u')') { if (--paren < 0) return false; }
        else if (c == u'{') brace++;
        else if (c == u'}') { if (--brace < 0) return false; }
        else if (c == u'[') brack++;
        else if (c == u']') { if (--brack < 0) return false; }
    }
    return paren == 0 && brace == 0 && brack == 0;
}

/* ---- Serialized script wire format ---- */
struct JsSerializedHeader {
    uint32_t magic;       /* 'CHKS' = 0x534B4843 */
    uint32_t version;     /* 1 */
    uint32_t char_count;  /* number of UTF-16 code units */
    uint32_t crc32;
};
static constexpr uint32_t kJsSerMagic = 0x534B4843u;

/* ---- Core Runtime & Context APIs ---- */

static WINAPI JsErrorCode tt_JsCreateRuntime(JsRuntimeAttributes attributes, JsThreadServiceCallback threadService, JsRuntimeHandle *runtime)
{
    if (!tt::com_clear(runtime)) return JsErrorNullArgument;
    auto *rt = new (std::nothrow) JsRuntimeObj();
    if (!rt) return JsErrorOutOfMemory;
    rt->attributes = attributes;
    rt->thread_service = threadService;
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.runtimes)) {
            my_gen = ++st.next_rt_gen;
            rt->gen = my_gen;
            st.runtimes.insert(rt);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete rt; return JsErrorOutOfMemory; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(runtime), rt)) {
        bool owned = false;
        {
            JsState &st = js_state();
            tt::SysvScopedLock lk(st.mu);
            auto it = st.runtimes.find(rt);
            if (it != st.runtimes.end() && (*it)->gen == my_gen) {
                st.runtimes.erase(it);
                owned = true;
            }
        }
        if (owned) { rt->magic = 0; delete rt; }
        return JsErrorNullArgument;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsCollectGarbage(JsRuntimeHandle runtime)
{
    if (!runtime) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsRuntimeObj *rt = nullptr;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        auto *cand = (JsRuntimeObj *)runtime;
        if (st.runtimes.find(cand) == st.runtimes.end() || cand->magic != kJsRuntimeMagic)
            return JsErrorInvalidArgument;
        rt_pin.hold(cand);
        rt = cand;
    }
    using ObjCbList = std::vector<std::pair<JsObjectBeforeCollectCallback, std::pair<JsRef, void *>>>;
    auto *obj_cbs = new (std::nothrow) ObjCbList();
    if (!obj_cbs) return JsErrorOutOfMemory;
    tt::UnwindUndo cbs_undo(obj_cbs, [](void *p) { delete static_cast<ObjCbList *>(p); });
    JsBeforeCollectCallback bc = nullptr;
    void *bc_state = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock lk(rt->mu);
        bc = rt->before_collect_cb;
        bc_state = rt->before_collect_state;
        for (JsValueObj *v : rt->values) {
            if (v->before_collect_cb && v->ext_ref.load(std::memory_order_relaxed) == 0) {
                if (!tt::try_vec_grow(*obj_cbs, obj_cbs->size() + 1u)) { oom = true; break; }
                obj_cbs->push_back({v->before_collect_cb, {(JsRef)v, v->before_collect_state}});
            }
        }
    }
    if (oom) { cbs_undo.end(); delete obj_cbs; return JsErrorOutOfMemory; }
    if (bc && tt_code_callable((const void *)bc)) { tt::AppCall ac; bc(bc_state); }
    for (auto &item : *obj_cbs) {
        if (!tt_code_callable((const void *)item.first)) continue;
        tt::AppCall ac;
        item.first(item.second.first, item.second.second);
    }
    cbs_undo.end();
    delete obj_cbs;
    return JsNoError;
}

struct JsDisposeState {
    JsRuntimeObj *rt = nullptr;
    std::vector<std::pair<JsObjectBeforeCollectCallback, std::pair<JsRef, void *>>> obj_bc;
    std::vector<std::pair<JsFinalizeCallback, void *>> fins;
    std::vector<IUnknown *> releases;
    size_t rel_idx = 0;
    std::vector<JsValueObj *> vals;
    std::vector<JsContextObj *> ctxs;
    std::vector<JsPropIdObj *> pids;
};

static void js_dispose_cleanup(void *p)
{
    auto *ds = static_cast<JsDisposeState *>(p);
    if (!ds) return;
    for (JsValueObj *v : ds->vals) delete v;
    ds->vals.clear();
    for (JsContextObj *c : ds->ctxs) delete c;
    ds->ctxs.clear();
    for (JsPropIdObj *pid : ds->pids) delete pid;
    ds->pids.clear();
    delete ds->rt;
    ds->rt = nullptr;
    if (ds->rel_idx < ds->releases.size()) {
        tt::UnwindUndo cont(ds, js_dispose_cleanup);
        while (ds->rel_idx < ds->releases.size()) {
            IUnknown *u = ds->releases[ds->rel_idx++];
            if (u) tt::com_release_safe(u);
        }
        cont.end();
    }
    delete ds;
}

static WINAPI JsErrorCode tt_JsDisposeRuntime(JsRuntimeHandle runtime)
{
    if (!runtime) return JsErrorInvalidArgument;
    tt_undo_left();
    auto *ds = new (std::nothrow) JsDisposeState();
    if (!ds) return JsErrorOutOfMemory;
    auto *rt = (JsRuntimeObj *)runtime;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (st.runtimes.find(rt) == st.runtimes.end() || rt->magic != kJsRuntimeMagic) {
            delete ds;
            return JsErrorInvalidArgument;
        }
        if (rt->active_ctx_count.load() > 0) {
            delete ds;
            return JsErrorRuntimeInUse;
        }
        st.runtimes.erase(rt);
        tt::SysvScopedLock rlk(rt->mu);
        ds->rt = rt;
        ds->vals.swap(rt->values);
        ds->ctxs.swap(rt->contexts);
        ds->pids.swap(rt->prop_ids);
        rt->str_prop_map.clear();
        rt->sym_prop_map.clear();
        for (JsValueObj *v : ds->vals) st.values.erase(v);
        for (JsContextObj *c : ds->ctxs) st.contexts.erase(c);
        for (JsPropIdObj *p : ds->pids) st.prop_ids.erase(p);
    }
    for (JsValueObj *v : ds->vals) {
        if (v->before_collect_cb) ds->obj_bc.push_back({v->before_collect_cb, {(JsRef)v, v->before_collect_state}});
        if (v->finalize_cb) ds->fins.push_back({v->finalize_cb, v->finalize_state ? v->finalize_state : v->ext_data});
        if (v->inspectable) ds->releases.push_back(v->inspectable);
    }
    for (JsContextObj *c : ds->ctxs) {
        if (c->profiler_cb) ds->releases.push_back(c->profiler_cb);
    }
    tt::UnwindUndo undo(ds, js_dispose_cleanup);
    for (auto &b : ds->obj_bc) {
        if (!tt_code_callable((const void *)b.first)) continue;
        tt::AppCall ac;
        b.first(b.second.first, b.second.second);
    }
    for (auto &f : ds->fins) {
        if (!tt_code_callable((const void *)f.first)) continue;
        tt::AppCall ac;
        f.first(f.second);
    }
    while (ds->rel_idx < ds->releases.size()) {
        IUnknown *u = ds->releases[ds->rel_idx++];
        if (u) tt::com_release_safe(u);
    }
    undo.end();
    js_dispose_cleanup(ds);
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsCreateContext(JsRuntimeHandle runtime, JsContextRef *newContext)
{
    if (!tt::com_clear(newContext))
        return JsErrorNullArgument;
    if (!runtime) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsRuntimeObj *rt = nullptr;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        auto *cand = (JsRuntimeObj *)runtime;
        if (st.runtimes.find(cand) == st.runtimes.end() || cand->magic != kJsRuntimeMagic)
            return JsErrorInvalidArgument;
        rt_pin.hold(cand);
        rt = cand;
    }
    auto *ctx = new (std::nothrow) JsContextObj();
    if (!ctx) return JsErrorOutOfMemory;
    ctx->rt = rt;
    auto rollback_ctx = [&](bool inserted_ctx) {
        JsValueObj *init_vals[9] = {
            ctx->val_undef, ctx->val_null, ctx->val_true, ctx->val_false,
            ctx->obj_proto, ctx->arr_proto, ctx->fn_proto, ctx->err_proto, ctx->global_obj
        };
        JsValueObj *owned_vals[9] = {};
        size_t n_owned = 0;
        bool ctx_owned = !inserted_ctx;
        {
            JsState &st = js_state();
            tt::SysvScopedLock lk(st.mu);
            tt::SysvScopedLock rlk(rt->mu);
            if (inserted_ctx) {
                ctx_owned = (st.contexts.erase(ctx) != 0);
                if (ctx_owned) {
                    auto cit = std::find(rt->contexts.begin(), rt->contexts.end(), ctx);
                    if (cit != rt->contexts.end()) rt->contexts.erase(cit);
                }
            }
            if (ctx_owned) {
                for (JsValueObj *v : init_vals) {
                    if (v && st.values.erase(v) != 0) {
                        owned_vals[n_owned++] = v;
                        auto vit = std::find(rt->values.begin(), rt->values.end(), v);
                        if (vit != rt->values.end()) rt->values.erase(vit);
                    }
                }
            }
        }
        for (size_t i = 0; i < n_owned; ++i) {
            js_account_free(rt, sizeof(JsValueObj));
            delete owned_vals[i];
        }
        if (ctx_owned) delete ctx;
    };
    ctx->val_undef = js_alloc_value(ctx, JsUndefined);
    ctx->val_null  = js_alloc_value(ctx, JsNull);
    ctx->val_true  = js_alloc_value(ctx, JsBoolean);
    ctx->val_false = js_alloc_value(ctx, JsBoolean);
    ctx->obj_proto = js_alloc_value(ctx, JsObject);
    ctx->arr_proto = js_alloc_value(ctx, JsObject);
    ctx->fn_proto  = js_alloc_value(ctx, JsObject);
    ctx->err_proto = js_alloc_value(ctx, JsObject);
    ctx->global_obj = js_alloc_value(ctx, JsObject);
    if (!ctx->val_undef || !ctx->val_null || !ctx->val_true || !ctx->val_false ||
        !ctx->obj_proto || !ctx->arr_proto || !ctx->fn_proto || !ctx->err_proto || !ctx->global_obj) {
        rollback_ctx(false);
        return JsErrorOutOfMemory;
    }
    ctx->val_true->bool_val = true;
    ctx->val_false->bool_val = false;
    ctx->obj_proto->prototype = ctx->val_null;
    ctx->arr_proto->prototype = ctx->obj_proto;
    ctx->fn_proto->prototype  = ctx->obj_proto;
    ctx->err_proto->prototype = ctx->obj_proto;
    ctx->global_obj->prototype = ctx->obj_proto;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        tt::SysvScopedLock rlk(rt->mu);
        if (!tt::try_vec_grow(rt->contexts, rt->contexts.size() + 1u) ||
            !tt::try_hash_insert_probe(st.contexts)) {
            rlk.unlock();
            lk.unlock();
            rollback_ctx(false);
            return JsErrorOutOfMemory;
        }
        rt->contexts.push_back(ctx);
        st.contexts.insert(ctx);
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(newContext), ctx)) {
        rollback_ctx(true);
        return JsErrorNullArgument;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetCurrentContext(JsContextRef *currentContext)
{
    if (!tt::com_clear(currentContext)) return JsErrorNullArgument;
    JsContextObj *valid = nullptr;
    if (t_js_cur_ctx && is_valid_context(t_js_cur_ctx, &valid)) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(currentContext), valid)) return JsErrorNullArgument;
    } else {
        t_js_cur_ctx = nullptr;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetCurrentContext(JsContextRef context)
{
    JsState &st = js_state();
    tt::ScopedLock lk(st.mu);
    JsContextObj *next = nullptr;
    if (context != nullptr) {
        auto *c = (JsContextObj *)context;
        if (st.contexts.find(c) == st.contexts.end() || c->magic != kJsContextMagic)
            return JsErrorInvalidArgument;
        next = c;
    }
    JsContextObj *prev = nullptr;
    if (t_js_cur_ctx) {
        if (st.contexts.find(t_js_cur_ctx) != st.contexts.end() && t_js_cur_ctx->magic == kJsContextMagic)
            prev = t_js_cur_ctx;
        else
            t_js_cur_ctx = nullptr;
    }
    if (prev == next) return JsNoError;
    if (prev) prev->rt->active_ctx_count.fetch_sub(1);
    t_js_cur_ctx = next;
    if (next) next->rt->active_ctx_count.fetch_add(1);
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetRuntime(JsContextRef context, JsRuntimeHandle *runtime)
{
    if (!tt::com_clear(runtime)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    if (!is_valid_context(context, &ctx)) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(runtime), ctx->rt) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetContextData(JsContextRef context, void **data)
{
    if (!tt::com_clear(data)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    if (!is_valid_context(context, &ctx)) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(data, ctx->context_data) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetContextData(JsContextRef context, void *data)
{
    if (!context) return JsErrorInvalidArgument;
    JsState &st = js_state();
    tt::ScopedLock lk(st.mu);
    auto *ctx = (JsContextObj *)context;
    if (st.contexts.find(ctx) == st.contexts.end() || ctx->magic != kJsContextMagic)
        return JsErrorInvalidArgument;
    ctx->context_data = data;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetContextOfObject(JsValueRef object, JsContextRef *context)
{
    if (!tt::com_clear(context)) return JsErrorNullArgument;
    JsValueObj *v = nullptr;
    if (!is_valid_value(object, &v)) return JsErrorInvalidArgument;
    if (!is_object_type(v->type)) return JsErrorArgumentNotObject;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(context), v->ctx) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetRuntimeMemoryUsage(JsRuntimeHandle runtime, size_t *memoryUsage)
{
    if (!p3c_poke_size(memoryUsage, 0)) return JsErrorNullArgument;
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    size_t usage = 0;
    {
        tt::SysvScopedLock lk(rt->mu);
        usage = rt->mem_usage;
    }
    return p3c_poke_size(memoryUsage, usage) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetRuntimeMemoryLimit(JsRuntimeHandle runtime, size_t *memoryLimit)
{
    if (!p3c_poke_size(memoryLimit, 0)) return JsErrorNullArgument;
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    size_t limit = 0;
    {
        tt::SysvScopedLock lk(rt->mu);
        limit = rt->mem_limit;
    }
    return p3c_poke_size(memoryLimit, limit) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetRuntimeMemoryLimit(JsRuntimeHandle runtime, size_t memoryLimit)
{
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    tt::SysvScopedLock lk(rt->mu);
    rt->mem_limit = memoryLimit;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetRuntimeMemoryAllocationCallback(JsRuntimeHandle runtime, void *callbackState, JsMemoryAllocationCallback allocationCallback)
{
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    if (allocationCallback && !tt_code_callable((const void *)allocationCallback)) return JsErrorInvalidArgument;
    tt::SysvScopedLock lk(rt->mu);
    rt->mem_cb = allocationCallback;
    rt->mem_cb_state = callbackState;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetRuntimeBeforeCollectCallback(JsRuntimeHandle runtime, void *callbackState, JsBeforeCollectCallback beforeCollectCallback)
{
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    if (beforeCollectCallback && !tt_code_callable((const void *)beforeCollectCallback)) return JsErrorInvalidArgument;
    tt::SysvScopedLock lk(rt->mu);
    rt->before_collect_cb = beforeCollectCallback;
    rt->before_collect_state = callbackState;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetObjectBeforeCollectCallback(JsRef ref, void *callbackState, JsObjectBeforeCollectCallback objectBeforeCollectCallback)
{
    JsValueObj *v = nullptr;
    if (!is_valid_value(ref, &v)) return JsErrorInvalidArgument;
    if (objectBeforeCollectCallback && !tt_code_callable((const void *)objectBeforeCollectCallback)) return JsErrorInvalidArgument;
    v->before_collect_cb = objectBeforeCollectCallback;
    v->before_collect_state = callbackState;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsDisableRuntimeExecution(JsRuntimeHandle runtime)
{
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    if (!(rt->attributes & JsRuntimeAttributeAllowScriptInterrupt)) return JsErrorCannotDisableExecution;
    tt::SysvScopedLock lk(rt->mu);
    rt->exec_disabled = true;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsEnableRuntimeExecution(JsRuntimeHandle runtime)
{
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    tt::SysvScopedLock lk(rt->mu);
    rt->exec_disabled = false;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsIsRuntimeExecutionDisabled(JsRuntimeHandle runtime, bool *isDisabled)
{
    if (!p3c_poke_bool(isDisabled, false)) return JsErrorNullArgument;
    JsRuntimeObj *rt = nullptr;
    if (!is_valid_runtime(runtime, &rt)) return JsErrorInvalidArgument;
    bool disabled = false;
    {
        tt::SysvScopedLock lk(rt->mu);
        disabled = rt->exec_disabled;
    }
    return p3c_poke_bool(isDisabled, disabled) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsIdle(uint32_t *nextIdleTick)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    if (!(ctx->rt->attributes & JsRuntimeAttributeEnableIdleProcessing)) return JsErrorIdleNotEnabled;
    if (nextIdleTick && !tt::com_poke_u32_ms(nextIdleTick, 0xFFFFFFFFu))
        return JsErrorInvalidArgument;
    return JsNoError;
}

/* ---- Ref Counting ---- */

static uint32_t atomic_dec_clamp(std::atomic<uint32_t> &a)
{
    uint32_t cur = a.load(std::memory_order_relaxed);
    while (cur > 0) {
        if (a.compare_exchange_weak(cur, cur - 1u, std::memory_order_relaxed))
            return cur - 1u;
    }
    return 0u;
}

static WINAPI JsErrorCode tt_JsAddRef(JsRef ref, uint32_t *count)
{
    if (!ref) return JsErrorNullArgument;
    if (count && !tt_mem_writable(count, sizeof(*count))) return JsErrorInvalidArgument;
    uint32_t c = 0;
    {
        JsState &st = js_state();
        tt::ScopedLock lk(st.mu);
        auto *v = (JsValueObj *)ref;
        auto *ctx = (JsContextObj *)ref;
        auto *pid = (JsPropIdObj *)ref;
        if (st.values.find(v) != st.values.end() && v->magic == kJsValueMagic)
            c = v->ext_ref.fetch_add(1, std::memory_order_relaxed) + 1u;
        else if (st.contexts.find(ctx) != st.contexts.end() && ctx->magic == kJsContextMagic)
            c = ctx->ext_ref.fetch_add(1, std::memory_order_relaxed) + 1u;
        else if (st.prop_ids.find(pid) != st.prop_ids.end() && pid->magic == kJsPropIdMagic)
            c = pid->ext_ref.fetch_add(1, std::memory_order_relaxed) + 1u;
        else return JsErrorInvalidArgument;
    }
    if (count && !tt::com_poke_u32_ms(count, c)) return JsErrorInvalidArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsRelease(JsRef ref, uint32_t *count)
{
    if (!ref) return JsErrorNullArgument;
    if (count && !tt_mem_writable(count, sizeof(*count))) return JsErrorInvalidArgument;
    uint32_t c = 0;
    {
        JsState &st = js_state();
        tt::ScopedLock lk(st.mu);
        auto *v = (JsValueObj *)ref;
        auto *ctx = (JsContextObj *)ref;
        auto *pid = (JsPropIdObj *)ref;
        if (st.values.find(v) != st.values.end() && v->magic == kJsValueMagic)
            c = atomic_dec_clamp(v->ext_ref);
        else if (st.contexts.find(ctx) != st.contexts.end() && ctx->magic == kJsContextMagic)
            c = atomic_dec_clamp(ctx->ext_ref);
        else if (st.prop_ids.find(pid) != st.prop_ids.end() && pid->magic == kJsPropIdMagic)
            c = atomic_dec_clamp(pid->ext_ref);
        else return JsErrorInvalidArgument;
    }
    if (count && !tt::com_poke_u32_ms(count, c)) return JsErrorInvalidArgument;
    return JsNoError;
}

/* ---- Singletons & Primitives ---- */

static WINAPI JsErrorCode tt_JsGetUndefinedValue(JsValueRef *undefinedValue)
{
    if (!tt::com_clear(undefinedValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(undefinedValue), ctx->val_undef) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetNullValue(JsValueRef *nullValue)
{
    if (!tt::com_clear(nullValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(nullValue), ctx->val_null) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetTrueValue(JsValueRef *trueValue)
{
    if (!tt::com_clear(trueValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(trueValue), ctx->val_true) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetFalseValue(JsValueRef *falseValue)
{
    if (!tt::com_clear(falseValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(falseValue), ctx->val_false) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetGlobalObject(JsValueRef *globalObject)
{
    if (!tt::com_clear(globalObject)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(globalObject), ctx->global_obj) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsBoolToBoolean(bool value, JsValueRef *booleanValue)
{
    if (!tt::com_clear(booleanValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(booleanValue), value ? ctx->val_true : ctx->val_false) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsBooleanToBool(JsValueRef value, bool *boolValue)
{
    if (!boolValue || !tt_mem_writable(boolValue, sizeof(*boolValue))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    if (v->type != JsBoolean) return JsErrorInvalidArgument;
    return p3c_poke_bool(boolValue, v->bool_val) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsIntToNumber(int intValue, JsValueRef *value)
{
    if (!tt::com_clear(value)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = js_make_number(ctx, (double)intValue);
    if (!v) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsDoubleToNumber(double doubleValue, JsValueRef *value)
{
    if (!tt::com_clear(value)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = js_make_number(ctx, doubleValue);
    if (!v) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsNumberToInt(JsValueRef value, int *intValue)
{
    if (!intValue || !tt_mem_writable(intValue, sizeof(*intValue))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v) || v->type != JsNumber) return JsErrorInvalidArgument;
    int iv = (std::isnan(v->num_val) || std::isinf(v->num_val)) ? 0 : (int)(int64_t)v->num_val;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(intValue), (uint32_t)iv) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsNumberToDouble(JsValueRef value, double *doubleValue)
{
    if (!doubleValue || !tt_mem_writable(doubleValue, sizeof(*doubleValue))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v) || v->type != JsNumber) return JsErrorInvalidArgument;
    uint64_t bits = 0;
    memcpy(&bits, &v->num_val, sizeof(bits));
    return p3c_poke_u64(doubleValue, bits) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsPointerToString(const WCHAR *stringValue, size_t stringLength, JsValueRef *value)
{
    if (!tt::com_clear(value)) return JsErrorNullArgument;
    if (stringLength > 0 && !stringValue) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsOwn<std::u16string> s;
    if (!s) return JsErrorOutOfMemory;
    if (!read_guest_wstr_len(stringValue, stringLength, s.p)) return JsErrorInvalidArgument;
    JsValueObj *v = js_make_string(ctx, *s);
    if (!v) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsStringToPointer(JsValueRef value, const WCHAR **stringValue, size_t *stringLength)
{
    if (!stringValue || !stringLength ||
        !tt_mem_writable(stringValue, sizeof(*stringValue)) ||
        !tt_mem_writable(stringLength, sizeof(*stringLength))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v) || v->type != JsString) return JsErrorInvalidArgument;
    WCHAR *p = js_ensure_guest_wstr(v);
    if (!p) return JsErrorOutOfMemory;
    if (!tt::com_poke_ptr_ms((void **)stringValue, p) ||
        !p3c_poke_size(stringLength, v->str_val.size()))
        return JsErrorNullArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetStringLength(JsValueRef stringValue, int *length)
{
    if (!length || !tt_mem_writable(length, sizeof(*length))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(stringValue, &v) || v->type != JsString) return JsErrorInvalidArgument;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(length), (uint32_t)(int)v->str_val.size()) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetValueType(JsValueRef value, JsValueType *type)
{
    if (!type || !tt_mem_writable(type, sizeof(*type))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(type), (uint32_t)v->type) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsConvertValueToBoolean(JsValueRef value, JsValueRef *booleanValue)
{
    if (!tt::com_clear(booleanValue)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(booleanValue), js_to_bool_internal(v) ? ctx->val_true : ctx->val_false) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsConvertValueToNumber(JsValueRef value, JsValueRef *numberValue)
{
    if (!tt::com_clear(numberValue)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    JsValueObj *r = js_make_number(ctx, js_to_number_internal(v));
    if (!r) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(numberValue), r) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsConvertValueToString(JsValueRef value, JsValueRef *stringValue)
{
    if (!tt::com_clear(stringValue)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    bool oom = false;
    JsOwn<std::u16string> s(js_to_string_internal(v, &oom));
    if (oom || !s) return JsErrorOutOfMemory;
    JsValueObj *r = js_make_string(ctx, *s);
    if (!r) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(stringValue), r) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsConvertValueToObject(JsValueRef value, JsValueRef *object)
{
    if (!tt::com_clear(object)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v)) return JsErrorInvalidArgument;
    if (v->type == JsNull || v->type == JsUndefined) {
        ctx->has_exception = true;
        ctx->exception = js_make_error_obj(ctx, u"TypeError", js_make_string(ctx, u"Cannot convert null or undefined to object"));
        return JsErrorScriptException;
    }
    if (is_object_type(v->type))
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), v) ? JsNoError : JsErrorNullArgument;
    JsValueObj *box = js_alloc_value(ctx, JsObject);
    if (!box) return JsErrorOutOfMemory;
    js_obj_set_prop(box, js_intern_prop_name(ctx->rt, u"valueOf"), v);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), box) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsEquals(JsValueRef object1, JsValueRef object2, bool *result)
{
    if (!p3c_poke_bool(result, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *a = nullptr, *b = nullptr;
    if (!is_valid_value(object1, &a) || !is_valid_value(object2, &b)) return JsErrorInvalidArgument;
    return p3c_poke_bool(result, js_equals_internal(a, b)) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsStrictEquals(JsValueRef object1, JsValueRef object2, bool *result)
{
    if (!p3c_poke_bool(result, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *a = nullptr, *b = nullptr;
    if (!is_valid_value(object1, &a) || !is_valid_value(object2, &b)) return JsErrorInvalidArgument;
    return p3c_poke_bool(result, js_strict_equals_internal(a, b)) ? JsNoError : JsErrorNullArgument;
}

/* ---- Symbols & Property IDs ---- */

static WINAPI JsErrorCode tt_JsCreateSymbol(JsValueRef description, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *desc = nullptr;
    if (description && !is_valid_value(description, &desc)) return JsErrorInvalidArgument;
    JsValueObj *sym = js_alloc_value(ctx, JsSymbol);
    if (!sym) return JsErrorOutOfMemory;
    sym->symbol_desc = desc;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), sym) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetPropertyIdFromName(const WCHAR *name, JsPropertyIdRef *propertyId)
{
    if (!name || !tt::com_clear(propertyId)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    std::u16string s;
    if (!read_guest_wstr(name, &s)) return JsErrorInvalidArgument;
    JsPropIdObj *pid = js_intern_prop_name(ctx->rt, s);
    if (!pid) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertyId), pid) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetPropertyNameFromId(JsPropertyIdRef propertyId, const WCHAR **name)
{
    if (!tt::com_clear((void **)name)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    if (pid->id_type != JsPropertyIdTypeString || !pid->guest_name) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms((void **)name, pid->guest_name) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetPropertyIdFromSymbol(JsValueRef symbol, JsPropertyIdRef *propertyId)
{
    if (!tt::com_clear(propertyId)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *sym = nullptr;
    if (!is_valid_value(symbol, &sym) || sym->type != JsSymbol) return JsErrorInvalidArgument;
    JsPropIdObj *pid = js_intern_prop_symbol(ctx->rt, sym);
    if (!pid) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertyId), pid) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetSymbolFromPropertyId(JsPropertyIdRef propertyId, JsValueRef *symbol)
{
    if (!tt::com_clear(symbol)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_prop_id(propertyId, &pid) || pid->id_type != JsPropertyIdTypeSymbol) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(symbol), pid->symbol) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetPropertyIdType(JsPropertyIdRef propertyId, JsPropertyIdType *propertyIdType)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(propertyIdType), (uint32_t)JsPropertyIdTypeString))
        return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(propertyIdType), (uint32_t)pid->id_type) ? JsNoError : JsErrorNullArgument;
}

/* ---- Objects, Properties, Prototypes, Arrays ---- */

static WINAPI JsErrorCode tt_JsCreateObject(JsValueRef *object)
{
    if (!tt::com_clear(object)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = js_alloc_value(ctx, JsObject);
    if (!v) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCreateExternalObject(void *data, JsFinalizeCallback finalizeCallback, JsValueRef *object)
{
    if (!tt::com_clear(object)) return JsErrorNullArgument;
    if (finalizeCallback && !tt_code_callable((const void *)finalizeCallback)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = js_alloc_value(ctx, JsObject);
    if (!v) return JsErrorOutOfMemory;
    v->has_ext_data = true;
    v->ext_data = data;
    v->finalize_cb = finalizeCallback;
    v->finalize_state = data;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsHasExternalData(JsValueRef object, bool *value)
{
    if (!p3c_poke_bool(value, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(object, &v)) return JsErrorInvalidArgument;
    return p3c_poke_bool(value, v->has_ext_data) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetExternalData(JsValueRef object, void **externalData)
{
    if (!tt::com_clear(externalData)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(object, &v) || !v->has_ext_data) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(externalData, v->ext_data) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetExternalData(JsValueRef object, void *externalData)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(object, &v) || !v->has_ext_data) return JsErrorInvalidArgument;
    v->ext_data = externalData;
    v->finalize_state = externalData;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetProperty(JsValueRef object, JsPropertyIdRef propertyId, JsValueRef *value)
{
    if (!tt::com_clear(value)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type) && obj->type != JsString) return JsErrorArgumentNotObject;
    JsValueObj *res = js_obj_get_prop(ctx, obj, pid);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), res) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetProperty(JsValueRef object, JsPropertyIdRef propertyId, JsValueRef value, bool useStrictRules)
{
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *val = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid) || !is_valid_value(value, &val))
        return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    if (!js_obj_set_prop(obj, pid, val) && useStrictRules) {
        ctx->has_exception = true;
        ctx->exception = js_make_error_obj(ctx, u"TypeError", js_make_string(ctx, u"Cannot assign to read-only or non-extensible property"));
        return JsErrorScriptException;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsHasProperty(JsValueRef object, JsPropertyIdRef propertyId, bool *hasProperty)
{
    if (!p3c_poke_bool(hasProperty, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    return p3c_poke_bool(hasProperty, js_obj_has_prop(obj, pid)) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsDeleteProperty(JsValueRef object, JsPropertyIdRef propertyId, bool useStrictRules, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    auto it = obj->props.find(pid);
    if (it != obj->props.end()) {
        if (!it->second.configurable) {
            if (useStrictRules) {
                ctx->has_exception = true;
                ctx->exception = js_make_error_obj(ctx, u"TypeError", js_make_string(ctx, u"Cannot delete non-configurable property"));
                return JsErrorScriptException;
            }
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), ctx->val_false) ? JsNoError : JsErrorNullArgument;
        }
        obj->props.erase(it);
        obj->prop_order.erase(std::remove(obj->prop_order.begin(), obj->prop_order.end(), pid), obj->prop_order.end());
    }
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), ctx->val_true) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsDefineProperty(JsValueRef object, JsPropertyIdRef propertyId, JsValueRef propertyDescriptor, bool *result)
{
    if (!p3c_poke_bool(result, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *desc = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid) || !is_valid_value(propertyDescriptor, &desc))
        return JsErrorInvalidArgument;
    if (!is_object_type(obj->type) || !is_object_type(desc->type)) return JsErrorArgumentNotObject;
    auto it = obj->props.find(pid);
    if (it == obj->props.end() && !obj->extensible) return p3c_poke_bool(result, false) ? JsNoError : JsErrorNullArgument;
    if (it != obj->props.end() && !it->second.configurable) return p3c_poke_bool(result, false) ? JsNoError : JsErrorNullArgument;
    JsPropSlot slot;
    if (it != obj->props.end()) slot = it->second;
    else { slot.value = ctx->val_undef; slot.writable = false; slot.enumerable = false; slot.configurable = false; }
    JsPropIdObj *id_val = js_intern_prop_name(ctx->rt, u"value");
    JsPropIdObj *id_wr  = js_intern_prop_name(ctx->rt, u"writable");
    JsPropIdObj *id_en  = js_intern_prop_name(ctx->rt, u"enumerable");
    JsPropIdObj *id_cfg = js_intern_prop_name(ctx->rt, u"configurable");
    if (id_val && desc->props.count(id_val)) slot.value = desc->props[id_val].value;
    if (id_wr  && desc->props.count(id_wr))  slot.writable = js_to_bool_internal(desc->props[id_wr].value);
    if (id_en  && desc->props.count(id_en))  slot.enumerable = js_to_bool_internal(desc->props[id_en].value);
    if (id_cfg && desc->props.count(id_cfg)) slot.configurable = js_to_bool_internal(desc->props[id_cfg].value);
    if (it == obj->props.end()) obj->prop_order.push_back(pid);
    obj->props[pid] = slot;
    return p3c_poke_bool(result, true) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetOwnPropertyDescriptor(JsValueRef object, JsPropertyIdRef propertyId, JsValueRef *propertyDescriptor)
{
    if (!tt::com_clear(propertyDescriptor)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    JsPropIdObj *pid = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_prop_id(propertyId, &pid)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    auto it = obj->props.find(pid);
    if (it == obj->props.end())
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertyDescriptor), ctx->val_undef) ? JsNoError : JsErrorNullArgument;
    /* Snapshot slot before js_alloc_value (rt->mem_cb may mutate obj->props and invalidate iterators). */
    JsPropSlot slot = it->second;
    JsValueObj *desc = js_alloc_value(ctx, JsObject);
    if (!desc) return JsErrorOutOfMemory;
    js_obj_set_prop(desc, js_intern_prop_name(ctx->rt, u"value"), slot.value ? slot.value : ctx->val_undef);
    js_obj_set_prop(desc, js_intern_prop_name(ctx->rt, u"writable"), slot.writable ? ctx->val_true : ctx->val_false);
    js_obj_set_prop(desc, js_intern_prop_name(ctx->rt, u"enumerable"), slot.enumerable ? ctx->val_true : ctx->val_false);
    js_obj_set_prop(desc, js_intern_prop_name(ctx->rt, u"configurable"), slot.configurable ? ctx->val_true : ctx->val_false);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertyDescriptor), desc) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetOwnPropertyNames(JsValueRef object, JsValueRef *propertyNames)
{
    if (!tt::com_clear(propertyNames)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    JsOwn<std::vector<std::u16string>> snap;
    if (!snap) return JsErrorOutOfMemory;
    snap->reserve(obj->prop_order.size());
    for (JsPropIdObj *pid : obj->prop_order) {
        if (pid->id_type == JsPropertyIdTypeString && obj->props.count(pid))
            snap->push_back(pid->name);
    }
    JsValueObj *arr = js_alloc_value(ctx, JsArray);
    if (!arr) return JsErrorOutOfMemory;
    for (const auto &nm : *snap) {
        JsValueObj *sv = js_make_string(ctx, nm);
        if (!sv) return JsErrorOutOfMemory;
        arr->array_elems[arr->array_len++] = sv;
    }
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertyNames), arr) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetOwnPropertySymbols(JsValueRef object, JsValueRef *propertySymbols)
{
    if (!tt::com_clear(propertySymbols)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    JsOwn<std::vector<JsValueObj *>> snap;
    if (!snap) return JsErrorOutOfMemory;
    snap->reserve(obj->prop_order.size());
    for (JsPropIdObj *pid : obj->prop_order) {
        if (pid->id_type == JsPropertyIdTypeSymbol && pid->symbol && obj->props.count(pid))
            snap->push_back(pid->symbol);
    }
    JsValueObj *arr = js_alloc_value(ctx, JsArray);
    if (!arr) return JsErrorOutOfMemory;
    for (JsValueObj *sym : *snap) arr->array_elems[arr->array_len++] = sym;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(propertySymbols), arr) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetPrototype(JsValueRef object, JsValueRef *prototypeObject)
{
    if (!tt::com_clear(prototypeObject)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(prototypeObject), obj->prototype ? obj->prototype : ctx->val_null) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetPrototype(JsValueRef object, JsValueRef prototypeObject)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *proto = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(prototypeObject, &proto)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    if (proto->type != JsNull && !is_object_type(proto->type)) return JsErrorInvalidArgument;
    /* Prevent prototype cycles */
    for (JsValueObj *c = proto; c && c->type != JsNull; c = c->prototype)
        if (c == obj) return JsErrorInvalidArgument;
    obj->prototype = (proto->type == JsNull) ? ctx->val_null : proto;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetExtensionAllowed(JsValueRef object, bool *value)
{
    if (!p3c_poke_bool(value, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    return p3c_poke_bool(value, obj->extensible) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsPreventExtension(JsValueRef object)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    obj->extensible = false;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsInstanceOf(JsValueRef object, JsValueRef constructor, bool *result)
{
    if (!p3c_poke_bool(result, false)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *ctor = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(constructor, &ctor)) return JsErrorInvalidArgument;
    if (ctor->type != JsFunction) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return p3c_poke_bool(result, false) ? JsNoError : JsErrorNullArgument;
    JsValueObj *cproto = js_obj_get_prop(ctx, ctor, js_intern_prop_name(ctx->rt, u"prototype"));
    if (!cproto || !is_object_type(cproto->type))
        return p3c_poke_bool(result, false) ? JsNoError : JsErrorNullArgument;
    JsValueObj *cur = obj->prototype, *tort = cur;
    bool step = false;
    while (cur && cur->type != JsNull) {
        if (cur == cproto)
            return p3c_poke_bool(result, true) ? JsNoError : JsErrorNullArgument;
        cur = cur->prototype;
        if (step && tort && tort->type != JsNull) tort = tort->prototype;
        step = !step;
        if (cur && cur == tort) break;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsCreateArray(uint32_t length, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *arr = js_alloc_value(ctx, JsArray);
    if (!arr) return JsErrorOutOfMemory;
    arr->array_len = length;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), arr) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetIndexedProperty(JsValueRef object, JsValueRef index, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *idx = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(index, &idx)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    JsPropIdObj *pid = (idx->type == JsSymbol)
        ? js_intern_prop_symbol(ctx->rt, idx)
        : js_intern_prop_name(ctx->rt, js_to_string_internal(idx));
    JsValueObj *res = js_obj_get_prop(ctx, obj, pid);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), res) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsSetIndexedProperty(JsValueRef object, JsValueRef index, JsValueRef value)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *idx = nullptr, *val = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(index, &idx) || !is_valid_value(value, &val))
        return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    JsPropIdObj *pid = (idx->type == JsSymbol)
        ? js_intern_prop_symbol(ctx->rt, idx)
        : js_intern_prop_name(ctx->rt, js_to_string_internal(idx));
    js_obj_set_prop(obj, pid, val);
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsHasIndexedProperty(JsValueRef object, JsValueRef index, bool *result)
{
    if (!p3c_poke_bool(result, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *idx = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(index, &idx)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    JsPropIdObj *pid = (idx->type == JsSymbol)
        ? js_intern_prop_symbol(ctx->rt, idx)
        : js_intern_prop_name(ctx->rt, js_to_string_internal(idx));
    return p3c_poke_bool(result, js_obj_has_prop(obj, pid)) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsDeleteIndexedProperty(JsValueRef object, JsValueRef index)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr, *idx = nullptr;
    if (!is_valid_value(object, &obj) || !is_valid_value(index, &idx)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type)) return JsErrorArgumentNotObject;
    if (obj->type == JsArray) {
        uint32_t i = 0;
        if (js_parse_array_index(js_to_string_internal(idx), &i) && i < obj->array_len) {
            obj->array_elems.erase(i);
            return JsNoError;
        }
    }
    JsPropIdObj *pid = (idx->type == JsSymbol)
        ? js_intern_prop_symbol(ctx->rt, idx)
        : js_intern_prop_name(ctx->rt, js_to_string_internal(idx));
    obj->props.erase(pid);
    obj->prop_order.erase(std::remove(obj->prop_order.begin(), obj->prop_order.end(), pid), obj->prop_order.end());
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetIndexedPropertiesToExternalData(JsValueRef object, void *data, JsTypedArrayType arrayType, uint32_t elementLength)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    if (!is_object_type(obj->type) || typed_array_elem_size(arrayType) == 0) return JsErrorInvalidArgument;
    obj->has_idx_ext = (data != nullptr);
    obj->idx_ext_data = data;
    obj->idx_ext_type = arrayType;
    obj->idx_ext_len = elementLength;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsHasIndexedPropertiesExternalData(JsValueRef object, bool *value)
{
    if (!p3c_poke_bool(value, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj)) return JsErrorInvalidArgument;
    return p3c_poke_bool(value, obj->has_idx_ext) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetIndexedPropertiesExternalData(JsValueRef object, void **data, JsTypedArrayType *arrayType, uint32_t *elementLength)
{
    if (!data || !arrayType || !elementLength ||
        !tt_mem_writable(data, sizeof(*data)) ||
        !tt_mem_writable(arrayType, sizeof(*arrayType)) ||
        !tt_mem_writable(elementLength, sizeof(*elementLength))) return JsErrorNullArgument;
    if (!tt::com_clear(data) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arrayType), (uint32_t)JsArrayTypeUint8) ||
        !tt::com_poke_u32_ms(elementLength, 0u)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *obj = nullptr;
    if (!is_valid_value(object, &obj) || !obj->has_idx_ext) return JsErrorInvalidArgument;
    if (!tt::com_poke_ptr_ms(data, obj->idx_ext_data) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arrayType), (uint32_t)obj->idx_ext_type) ||
        !tt::com_poke_u32_ms(elementLength, obj->idx_ext_len)) return JsErrorNullArgument;
    return JsNoError;
}

/* ---- ArrayBuffer, TypedArray, DataView ---- */

static WINAPI JsErrorCode tt_JsCreateArrayBuffer(uint32_t byteLength, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    if (byteLength && !js_account_alloc(ctx->rt, byteLength)) return JsErrorOutOfMemory;
    uint8_t *buf = (uint8_t *)tt_heap_alloc(byteLength ? byteLength : 1u, true);
    if (!buf) { js_account_free(ctx->rt, byteLength); return JsErrorOutOfMemory; }
    struct AbUndo { JsRuntimeObj *rt; uint8_t *buf; uint32_t bytes; };
    AbUndo *au = new (std::nothrow) AbUndo{ ctx->rt, buf, byteLength };
    if (!au) { tt_heap_free(buf); js_account_free(ctx->rt, byteLength); return JsErrorOutOfMemory; }
    tt::UnwindUndo ab_undo(au, [](void *q) {
        auto *a = static_cast<AbUndo *>(q);
        if (a->buf) tt_heap_free(a->buf);
        if (a->bytes) {
            tt::SysvScopedLock lk(a->rt->mu);
            a->rt->mem_usage = (a->rt->mem_usage > a->bytes) ? (a->rt->mem_usage - a->bytes) : 0;
        }
        delete a;
    });
    JsValueObj *ab = js_alloc_value(ctx, JsArrayBuffer);
    ab_undo.end();
    delete au;
    if (!ab) { tt_heap_free(buf); js_account_free(ctx->rt, byteLength); return JsErrorOutOfMemory; }
    ab->buf_ptr = buf;
    ab->buf_len = byteLength;
    ab->buf_owned = true;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), ab) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCreateExternalArrayBuffer(void *data, uint32_t byteLength, JsFinalizeCallback finalizeCallback, void *callbackState, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    if (byteLength > 0 && !data) return JsErrorNullArgument;
    if (finalizeCallback && !tt_code_callable((const void *)finalizeCallback)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *ab = js_alloc_value(ctx, JsArrayBuffer);
    if (!ab) return JsErrorOutOfMemory;
    ab->buf_ptr = (uint8_t *)data;
    ab->buf_len = byteLength;
    ab->buf_owned = false;
    ab->finalize_cb = finalizeCallback;
    ab->finalize_state = callbackState;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), ab) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetArrayBufferStorage(JsValueRef arrayBuffer, uint8_t **buffer, uint32_t *bufferLength)
{
    if (!buffer || !bufferLength ||
        !tt_mem_writable(buffer, sizeof(*buffer)) ||
        !tt_mem_writable(bufferLength, sizeof(*bufferLength))) return JsErrorNullArgument;
    if (!tt::com_clear(buffer) || !tt::com_poke_u32_ms(bufferLength, 0u)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *ab = nullptr;
    if (!is_valid_value(arrayBuffer, &ab) || ab->type != JsArrayBuffer) return JsErrorInvalidArgument;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(buffer), ab->buf_ptr) ||
        !tt::com_poke_u32_ms(bufferLength, ab->buf_len)) return JsErrorNullArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsCreateTypedArray(JsTypedArrayType arrayType, JsValueRef baseArray, uint32_t byteOffset, uint32_t elementLength, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    int esz = typed_array_elem_size(arrayType);
    if (esz == 0) return JsErrorInvalidArgument;
    size_t byte_len = 0;
    if (!tt::checked_mul((size_t)elementLength, (size_t)esz, &byte_len) || byte_len > UINT32_MAX)
        return JsErrorOutOfMemory;
    JsValueObj *ab = nullptr;
    if (baseArray == nullptr) {
        JsValueRef ab_ref = nullptr;
        e = tt_JsCreateArrayBuffer((uint32_t)byte_len, &ab_ref);
        if (e != JsNoError) return e;
        ab = (JsValueObj *)ab_ref;
        byteOffset = 0;
    } else {
        JsValueObj *base = nullptr;
        if (!is_valid_value(baseArray, &base)) return JsErrorInvalidArgument;
        if (base->type == JsArrayBuffer) {
            ab = base;
            if ((byteOffset % (uint32_t)esz) != 0) return JsErrorInvalidArgument;
            if (byteOffset > ab->buf_len || byte_len > (size_t)(ab->buf_len - byteOffset)) return JsErrorInvalidArgument;
        } else {
            return JsErrorInvalidArgument;
        }
    }
    JsValueObj *ta = js_alloc_value(ctx, JsTypedArray);
    if (!ta) return JsErrorOutOfMemory;
    ta->backing_ab = ab;
    ta->typed_type = arrayType;
    ta->view_byte_offset = byteOffset;
    ta->view_byte_length = (uint32_t)byte_len;
    ta->typed_elem_len = elementLength;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), ta) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetTypedArrayInfo(JsValueRef typedArray, JsTypedArrayType *arrayType, JsValueRef *arrayBuffer, uint32_t *byteOffset, uint32_t *byteLength)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *ta = nullptr;
    if (!is_valid_value(typedArray, &ta) || ta->type != JsTypedArray) return JsErrorInvalidArgument;
    if ((arrayType && !tt_mem_writable(arrayType, sizeof(*arrayType))) ||
        (arrayBuffer && !tt_mem_writable(arrayBuffer, sizeof(*arrayBuffer))) ||
        (byteOffset && !tt_mem_writable(byteOffset, sizeof(*byteOffset))) ||
        (byteLength && !tt_mem_writable(byteLength, sizeof(*byteLength))))
        return JsErrorInvalidArgument;
    if (arrayType && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arrayType), (uint32_t)ta->typed_type))
        return JsErrorInvalidArgument;
    if (arrayBuffer && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(arrayBuffer), ta->backing_ab))
        return JsErrorInvalidArgument;
    if (byteOffset && !tt::com_poke_u32_ms(byteOffset, ta->view_byte_offset))
        return JsErrorInvalidArgument;
    if (byteLength && !tt::com_poke_u32_ms(byteLength, ta->view_byte_length))
        return JsErrorInvalidArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsGetTypedArrayStorage(JsValueRef typedArray, uint8_t **buffer, uint32_t *bufferLength, JsTypedArrayType *arrayType, int *elementSize)
{
    if (!buffer || !bufferLength ||
        !tt_mem_writable(buffer, sizeof(*buffer)) ||
        !tt_mem_writable(bufferLength, sizeof(*bufferLength))) return JsErrorNullArgument;
    if ((arrayType && !tt_mem_writable(arrayType, sizeof(*arrayType))) ||
        (elementSize && !tt_mem_writable(elementSize, sizeof(*elementSize))))
        return JsErrorInvalidArgument;
    if (!tt::com_clear(buffer) || !tt::com_poke_u32_ms(bufferLength, 0u)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *ta = nullptr;
    if (!is_valid_value(typedArray, &ta) || ta->type != JsTypedArray || !ta->backing_ab) return JsErrorInvalidArgument;
    uint8_t *bp = ta->backing_ab->buf_ptr ? (ta->backing_ab->buf_ptr + ta->view_byte_offset) : nullptr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(buffer), bp) ||
        !tt::com_poke_u32_ms(bufferLength, ta->view_byte_length)) return JsErrorNullArgument;
    if (arrayType && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(arrayType), (uint32_t)ta->typed_type))
        return JsErrorInvalidArgument;
    if (elementSize && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(elementSize), (uint32_t)typed_array_elem_size(ta->typed_type)))
        return JsErrorInvalidArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsCreateDataView(JsValueRef arrayBuffer, uint32_t byteOffset, uint32_t byteLength, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *ab = nullptr;
    if (!is_valid_value(arrayBuffer, &ab) || ab->type != JsArrayBuffer) return JsErrorInvalidArgument;
    if (byteOffset > ab->buf_len) return JsErrorInvalidArgument;
    /* Win11 chakra.dll accepts byteOffset + byteLength > buf_len; clamp to stay bounds-safe. */
    uint32_t avail = ab->buf_len - byteOffset;
    JsValueObj *dv = js_alloc_value(ctx, JsDataView);
    if (!dv) return JsErrorOutOfMemory;
    dv->backing_ab = ab;
    dv->view_byte_offset = byteOffset;
    dv->view_byte_length = (byteLength <= avail) ? byteLength : avail;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), dv) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetDataViewStorage(JsValueRef dataView, uint8_t **buffer, uint32_t *bufferLength)
{
    if (!buffer || !bufferLength ||
        !tt_mem_writable(buffer, sizeof(*buffer)) ||
        !tt_mem_writable(bufferLength, sizeof(*bufferLength))) return JsErrorNullArgument;
    if (!tt::com_clear(buffer) || !tt::com_poke_u32_ms(bufferLength, 0u)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *dv = nullptr;
    if (!is_valid_value(dataView, &dv) || dv->type != JsDataView || !dv->backing_ab) return JsErrorInvalidArgument;
    uint8_t *bp = dv->backing_ab->buf_ptr ? (dv->backing_ab->buf_ptr + dv->view_byte_offset) : nullptr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(buffer), bp) ||
        !tt::com_poke_u32_ms(bufferLength, dv->view_byte_length)) return JsErrorNullArgument;
    return JsNoError;
}

/* ---- Functions & Calling ---- */

static WINAPI JsErrorCode tt_JsCreateFunction(JsNativeFunction nativeFunction, void *callbackState, JsValueRef *function)
{
    if (!nativeFunction || !tt::com_clear(function)) return JsErrorNullArgument;
    if (!tt_code_callable((const void *)nativeFunction)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *fn = js_alloc_value(ctx, JsFunction);
    if (!fn) return JsErrorOutOfMemory;
    fn->native_fn = nativeFunction;
    fn->native_state = callbackState;
    if (JsValueObj *proto = js_alloc_value(ctx, JsObject))
        js_obj_set_prop(fn, js_intern_prop_name(ctx->rt, u"prototype"), proto);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(function), fn) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCreateNamedFunction(JsValueRef name, JsNativeFunction nativeFunction, void *callbackState, JsValueRef *function)
{
    if (!nativeFunction || !tt::com_clear(function)) return JsErrorNullArgument;
    if (!tt_code_callable((const void *)nativeFunction)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *nv = nullptr;
    if (!is_valid_value(name, &nv) || nv->type != JsString) return JsErrorInvalidArgument;
    JsValueObj *fn = js_alloc_value(ctx, JsFunction);
    if (!fn) return JsErrorOutOfMemory;
    fn->native_fn = nativeFunction;
    fn->native_state = callbackState;
    fn->fn_name = nv->str_val;
    js_obj_set_prop(fn, js_intern_prop_name(ctx->rt, u"name"), nv);
    if (JsValueObj *proto = js_alloc_value(ctx, JsObject))
        js_obj_set_prop(fn, js_intern_prop_name(ctx->rt, u"prototype"), proto);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(function), fn) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCallFunction(JsValueRef function, JsValueRef *arguments, uint16_t argumentCount, JsValueRef *result)
{
    if (result && !tt::com_clear(result)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *fn = nullptr;
    if (!is_valid_value(function, &fn) || fn->type != JsFunction) return JsErrorInvalidArgument;
    JsOwn<std::vector<JsValueObj *>> args;
    if (!args) return JsErrorOutOfMemory;
    if (argumentCount > 0) {
        size_t bytes = 0;
        if (!arguments || !tt::checked_mul((size_t)argumentCount, sizeof(JsValueRef), &bytes) ||
            !tt_mem_readable(arguments, bytes)) return JsErrorInvalidArgument;
        args->resize(argumentCount);
        for (uint16_t i = 0; i < argumentCount; i++) {
            JsValueObj *av = nullptr;
            if (!is_valid_value(arguments[i], &av)) return JsErrorInvalidArgument;
            (*args)[i] = av;
        }
    }
    JsValueObj *res = ctx->val_undef;
    e = js_invoke_fn(ctx, fn, false, args->empty() ? nullptr : args->data(), argumentCount, &res);
    if (e != JsNoError) return e;
    if (result && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), res)) return JsErrorNullArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsConstructObject(JsValueRef function, JsValueRef *arguments, uint16_t argumentCount, JsValueRef *result)
{
    if (!tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *fn = nullptr;
    if (!is_valid_value(function, &fn) || fn->type != JsFunction) return JsErrorInvalidArgument;
    JsOwn<std::vector<JsValueObj *>> args;
    if (!args) return JsErrorOutOfMemory;
    if (argumentCount > 0) {
        size_t bytes = 0;
        if (!arguments || !tt::checked_mul((size_t)argumentCount, sizeof(JsValueRef), &bytes) ||
            !tt_mem_readable(arguments, bytes)) return JsErrorInvalidArgument;
        args->resize(argumentCount);
        for (uint16_t i = 0; i < argumentCount; i++) {
            JsValueObj *av = nullptr;
            if (!is_valid_value(arguments[i], &av)) return JsErrorInvalidArgument;
            (*args)[i] = av;
        }
    }
    JsValueObj *inst = js_alloc_value(ctx, JsObject);
    if (!inst) return JsErrorOutOfMemory;
    JsValueObj *fproto = js_obj_get_prop(ctx, fn, js_intern_prop_name(ctx->rt, u"prototype"));
    if (fproto && is_object_type(fproto->type)) inst->prototype = fproto;
    if (args->empty()) args->push_back(inst);
    else (*args)[0] = inst;
    JsValueObj *res = inst;
    e = js_invoke_fn(ctx, fn, true, args->data(), (uint16_t)args->size(), &res);
    if (e != JsNoError) return e;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), (res && is_object_type(res->type)) ? res : inst) ? JsNoError : JsErrorNullArgument;
}

/* ---- Errors & Exceptions ---- */

static JsErrorCode js_create_err_helper(const char16_t *kind, JsValueRef message, JsValueRef *error)
{
    if (!error || !tt::com_clear(error)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *mv = nullptr;
    if (message && !is_valid_value(message, &mv)) return JsErrorInvalidArgument;
    JsValueObj *err = js_make_error_obj(ctx, kind, mv);
    if (!err) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(error), err) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCreateError(JsValueRef message, JsValueRef *error)          { return js_create_err_helper(u"Error", message, error); }
static WINAPI JsErrorCode tt_JsCreateRangeError(JsValueRef message, JsValueRef *error)     { return js_create_err_helper(u"RangeError", message, error); }
static WINAPI JsErrorCode tt_JsCreateReferenceError(JsValueRef message, JsValueRef *error) { return js_create_err_helper(u"ReferenceError", message, error); }
static WINAPI JsErrorCode tt_JsCreateSyntaxError(JsValueRef message, JsValueRef *error)    { return js_create_err_helper(u"SyntaxError", message, error); }
static WINAPI JsErrorCode tt_JsCreateTypeError(JsValueRef message, JsValueRef *error)      { return js_create_err_helper(u"TypeError", message, error); }
static WINAPI JsErrorCode tt_JsCreateURIError(JsValueRef message, JsValueRef *error)       { return js_create_err_helper(u"URIError", message, error); }

static WINAPI JsErrorCode tt_JsHasException(bool *hasException)
{
    if (!p3c_poke_bool(hasException, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return p3c_poke_bool(hasException, ctx->has_exception) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsGetAndClearException(JsValueRef *exception)
{
    if (!tt::com_clear(exception)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    if (!ctx->has_exception) return JsErrorInvalidArgument;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(exception), ctx->exception ? ctx->exception : ctx->val_undef))
        return JsErrorNullArgument;
    ctx->has_exception = false;
    ctx->exception = nullptr;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetException(JsValueRef exception)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    JsValueObj *ex = nullptr;
    if (!is_valid_value(exception, &ex)) return JsErrorInvalidArgument;
    ctx->has_exception = true;
    ctx->exception = ex;
    return JsNoError;
}

/* ---- Script Parsing, Execution & Serialization ---- */

static JsErrorCode js_parse_script_u16(JsContextObj *ctx, std::u16string *code, std::u16string *url, JsValueRef *result)
{
    if (!js_syntax_check(*code)) {
        ctx->has_exception = true;
        ctx->exception = js_make_error_obj(ctx, u"SyntaxError", js_make_string(ctx, u"Syntax error"));
        return JsErrorScriptCompile;
    }
    JsValueObj *fn = js_alloc_value(ctx, JsFunction);
    if (!fn) return JsErrorOutOfMemory;
    fn->is_script_fn = true;
    fn->script_body = std::move(*code);
    if (url) fn->fn_name = std::move(*url);
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), fn) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsParseScriptWithAttributes(const WCHAR *script, JsSourceContext sourceContext, const WCHAR *sourceUrl, uint32_t parseAttributes, JsValueRef *result)
{
    (void)sourceContext; (void)parseAttributes;
    if (!script || !tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsOwn<std::u16string> code, url;
    if (!code || !url) return JsErrorOutOfMemory;
    if (!read_guest_wstr(script, code.p)) return JsErrorInvalidArgument;
    if (sourceUrl && !read_guest_wstr(sourceUrl, url.p)) return JsErrorInvalidArgument;
    return js_parse_script_u16(ctx, code.p, url.p, result);
}

static WINAPI JsErrorCode tt_JsParseScript(const WCHAR *script, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    return tt_JsParseScriptWithAttributes(script, sourceContext, sourceUrl, 0, result);
}

static JsErrorCode js_run_script_u16(JsContextObj *ctx, std::u16string *code, JsValueRef *result)
{
    if (ctx->rt->exec_disabled) return JsErrorInDisabledState;
    if (!js_syntax_check(*code)) {
        ctx->has_exception = true;
        ctx->exception = js_make_error_obj(ctx, u"SyntaxError", js_make_string(ctx, u"Syntax error"));
        return JsErrorScriptCompile;
    }
    JsOwn<JsEval> ev;
    if (!ev) return JsErrorOutOfMemory;
    ev->ctx = ctx;
    ev->src = std::move(*code);
    JsValueObj *r = ev->eval_program();
    if (ev->err != JsNoError) return ev->err;
    if (result && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(result), r ? r : ctx->val_undef)) return JsErrorNullArgument;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsRunScript(const WCHAR *script, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    (void)sourceContext;
    if (!script) { tt_raise_av(); return JsErrorNullArgument; }
    if (result && !tt::com_clear(result)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    if (ctx->rt->exec_disabled) return JsErrorInDisabledState;
    JsOwn<std::u16string> code;
    if (!code) return JsErrorOutOfMemory;
    if (!read_guest_wstr(script, code.p)) return JsErrorInvalidArgument;
    if (sourceUrl) {
        std::u16string url_chk;
        if (!read_guest_wstr(sourceUrl, &url_chk)) return JsErrorInvalidArgument;
    }
    return js_run_script_u16(ctx, code.p, result);
}

static WINAPI JsErrorCode tt_JsSerializeScript(const WCHAR *script, uint8_t *buffer, uint32_t *bufferSize)
{
    if (!script || !bufferSize || !tt_mem_writable(bufferSize, sizeof(*bufferSize))) return JsErrorNullArgument;
    uint32_t cur_sz = 0;
    if (!tt_peek_copy(&cur_sz, bufferSize, sizeof(cur_sz))) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx);
    if (e != JsNoError) return e;
    if (ctx->debugging) return JsErrorCannotSerializeDebugScript;
    std::u16string code;
    if (!read_guest_wstr(script, &code)) return JsErrorInvalidArgument;
    if (!js_syntax_check(code)) return JsErrorScriptCompile;
    size_t payload = 0;
    if (!tt::checked_mul(code.size(), sizeof(WCHAR), &payload) ||
        payload > UINT32_MAX - sizeof(JsSerializedHeader)) return JsErrorOutOfMemory;
    uint32_t needed = (uint32_t)(sizeof(JsSerializedHeader) + payload);
    if (!buffer || cur_sz < needed) {
        bool had_buf = (buffer != nullptr);
        if (!tt::com_poke_u32_ms(bufferSize, needed)) return JsErrorNullArgument;
        return had_buf ? JsErrorInvalidArgument : JsNoError;
    }
    if (!tt_mem_writable(buffer, needed)) return JsErrorInvalidArgument;
    JsSerializedHeader hdr;
    hdr.magic = kJsSerMagic;
    hdr.version = 1;
    hdr.char_count = (uint32_t)code.size();
    hdr.crc32 = payload ? tt_crc32(code.data(), payload) : 0u;
    if (!tt_poke_copy(buffer, &hdr, sizeof(hdr)) ||
        (payload && !tt_poke_copy(buffer + sizeof(hdr), code.data(), payload)))
        return JsErrorInvalidArgument;
    if (!tt::com_poke_u32_ms(bufferSize, needed)) return JsErrorNullArgument;
    return JsNoError;
}

static bool js_decode_serialized(const uint8_t *buffer, std::u16string *out_code)
{
    if (!buffer || !tt_mem_readable(buffer, sizeof(JsSerializedHeader))) return false;
    JsSerializedHeader hdr;
    memcpy(&hdr, buffer, sizeof(hdr));
    if (hdr.magic != kJsSerMagic || hdr.version != 1) return false;
    size_t payload = 0;
    if (!tt::checked_mul((size_t)hdr.char_count, sizeof(WCHAR), &payload)) return false;
    if (payload && !tt_mem_readable(buffer + sizeof(hdr), payload)) return false;
    if ((size_t)hdr.char_count > out_code->max_size()) return false;
    if ((size_t)hdr.char_count > out_code->capacity()) {
        std::u16string().swap(*out_code);
        size_t probe = 0;
        if (!tt::checked_add(payload, sizeof(WCHAR) + 64u, &probe) || !tt::try_alloc_probe(probe)) return false;
    }
    out_code->resize(hdr.char_count);
    if (payload && !tt_peek_copy(out_code->data(), buffer + sizeof(hdr), payload)) {
        std::u16string().swap(*out_code);
        return false;
    }
    uint32_t crc = payload ? tt_crc32(out_code->data(), payload) : 0u;
    if (crc != hdr.crc32) { out_code->clear(); return false; }
    return true;
}

static bool js_load_serialized_cb(JsSerializedScriptLoadSourceCallback loadCb, JsSerializedScriptUnloadCallback unloadCb,
                                  uint8_t *buffer, JsSourceContext sourceContext, std::u16string *code)
{
    if (js_decode_serialized(buffer, code)) return true;
    if (!loadCb) return false;
    JsHeapBuf g_buf(sizeof(const WCHAR *), true);
    if (!g_buf) return false;
    const WCHAR **g_src = static_cast<const WCHAR **>(g_buf.p);
    bool ok = false;
    { tt::AppCall ac; ok = loadCb(sourceContext, g_src); }
    const WCHAR *src_ptr = nullptr;
    bool got = ok && tt_peek_copy(&src_ptr, g_src, sizeof(src_ptr)) && src_ptr && read_guest_wstr(src_ptr, code);
    if (!got) return false;
    if (unloadCb && tt_code_callable((const void *)unloadCb)) { tt::AppCall ac; unloadCb(sourceContext); }
    return true;
}

static WINAPI JsErrorCode tt_JsParseSerializedScriptWithCallback(JsSerializedScriptLoadSourceCallback loadCb, JsSerializedScriptUnloadCallback unloadCb, uint8_t *buffer, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    if (!buffer || !tt::com_clear(result)) return JsErrorNullArgument;
    if ((loadCb && !tt_code_callable((const void *)loadCb)) ||
        (unloadCb && !tt_code_callable((const void *)unloadCb))) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsOwn<std::u16string> code, url;
    if (!code || !url) return JsErrorOutOfMemory;
    if (sourceUrl && !read_guest_wstr(sourceUrl, url.p)) return JsErrorInvalidArgument;
    if (!js_load_serialized_cb(loadCb, unloadCb, buffer, sourceContext, code.p)) return JsErrorBadSerializedScript;
    return js_parse_script_u16(ctx, code.p, url.p, result);
}

static WINAPI JsErrorCode tt_JsParseSerializedScript(const WCHAR *script, uint8_t *buffer, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    (void)sourceContext;
    if (!buffer || !tt::com_clear(result)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsOwn<std::u16string> code, url;
    if (!code || !url) return JsErrorOutOfMemory;
    if (sourceUrl && !read_guest_wstr(sourceUrl, url.p)) return JsErrorInvalidArgument;
    if (!js_decode_serialized(buffer, code.p)) {
        if (!script || !read_guest_wstr(script, code.p)) return JsErrorBadSerializedScript;
    }
    return js_parse_script_u16(ctx, code.p, url.p, result);
}

static WINAPI JsErrorCode tt_JsRunSerializedScriptWithCallback(JsSerializedScriptLoadSourceCallback loadCb, JsSerializedScriptUnloadCallback unloadCb, uint8_t *buffer, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    if (!buffer) return JsErrorNullArgument;
    if (result && !tt::com_clear(result)) return JsErrorInvalidArgument;
    if ((loadCb && !tt_code_callable((const void *)loadCb)) ||
        (unloadCb && !tt_code_callable((const void *)unloadCb))) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    if (ctx->rt->exec_disabled) return JsErrorInDisabledState;
    if (sourceUrl) {
        std::u16string url_chk;
        if (!read_guest_wstr(sourceUrl, &url_chk)) return JsErrorInvalidArgument;
    }
    JsOwn<std::u16string> code;
    if (!code) return JsErrorOutOfMemory;
    if (!js_load_serialized_cb(loadCb, unloadCb, buffer, sourceContext, code.p)) return JsErrorBadSerializedScript;
    return js_run_script_u16(ctx, code.p, result);
}

static WINAPI JsErrorCode tt_JsRunSerializedScript(const WCHAR *script, uint8_t *buffer, JsSourceContext sourceContext, const WCHAR *sourceUrl, JsValueRef *result)
{
    (void)sourceContext;
    if (!buffer) return JsErrorNullArgument;
    if (result && !tt::com_clear(result)) return JsErrorInvalidArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    if (ctx->rt->exec_disabled) return JsErrorInDisabledState;
    if (sourceUrl) {
        std::u16string url_chk;
        if (!read_guest_wstr(sourceUrl, &url_chk)) return JsErrorInvalidArgument;
    }
    JsOwn<std::u16string> code;
    if (!code) return JsErrorOutOfMemory;
    if (!js_decode_serialized(buffer, code.p)) {
        if (!script || !read_guest_wstr(script, code.p)) return JsErrorBadSerializedScript;
    }
    return js_run_script_u16(ctx, code.p, result);
}

/* ---- Promises, Debugging, Profiling, Heap Enum, Projections, Interop ---- */

static WINAPI JsErrorCode tt_JsSetPromiseContinuationCallback(JsPromiseContinuationCallback cb, void *callbackState)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    ctx->promise_cb = cb;
    ctx->promise_state = callbackState;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsSetProjectionEnqueueCallback(JsProjectionEnqueueCallback cb, void *context)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    ctx->proj_cb = cb;
    ctx->proj_ctx = context;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsProjectWinRTNamespace(const WCHAR *namespaceName)
{
    if (!namespaceName) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsOwn<std::u16string> ns, part;
    if (!ns || !part) return JsErrorOutOfMemory;
    if (!read_guest_wstr(namespaceName, ns.p) || ns->empty()) return JsErrorInvalidArgument;
    ctx->projected_namespaces.push_back(*ns);
    /* Project a namespace object hierarchy onto the global object (e.g. Windows.Foundation). */
    JsValueObj *cur = ctx->global_obj;
    size_t start = 0;
    while (start < ns->size()) {
        size_t dot = ns->find(u'.', start);
        *part = (dot == std::u16string::npos) ? ns->substr(start) : ns->substr(start, dot - start);
        if (!part->empty()) {
            JsPropIdObj *pid = js_intern_prop_name(ctx->rt, *part);
            JsValueObj *next = js_obj_get_prop(ctx, cur, pid);
            if (!next || !is_object_type(next->type)) {
                next = js_alloc_value(ctx, JsObject);
                if (!next) return JsErrorOutOfMemory;
                js_obj_set_prop(cur, pid, next);
            }
            cur = next;
        }
        if (dot == std::u16string::npos) break;
        start = dot + 1;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsStartDebugging(void)
{
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    if (ctx->debugging) return JsErrorAlreadyDebuggingContext;
    ctx->debugging = true;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsStartProfiling(IUnknown *callback, uint32_t eventMask, uint32_t context)
{
    if (!callback) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true, &rt_pin);
    if (e != JsNoError) return e;
    if (ctx->profiling) return JsErrorAlreadyProfilingContext;
    if (!tt::com_addref_safe(callback)) return JsErrorInvalidArgument;
    if (ctx->profiling) {
        tt::com_release_safe(callback);
        return JsErrorAlreadyProfilingContext;
    }
    ctx->profiler_cb = callback;
    ctx->profiler_mask = eventMask;
    ctx->profiler_ctx = context;
    ctx->profiling = true;
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsStopProfiling(HRESULT reason)
{
    (void)reason;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true, &rt_pin);
    if (e != JsNoError) return e;
    if (!ctx->profiling) return JsErrorInvalidArgument;
    IUnknown *old = ctx->profiler_cb;
    ctx->profiler_cb = nullptr;
    ctx->profiling = false;
    if (old) tt::com_release_safe(old);
    return JsNoError;
}

/* Minimal COM object returned by JsEnumerateHeap */
class JsHeapEnumObj final : public IUnknown {
    std::atomic<LONG> ref_{1};
    JsContextObj *ctx_ = nullptr;
public:
    explicit JsHeapEnumObj(JsContextObj *c) : ctx_(c) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_POINTER;
        if (g == IID_IUnknown) return tt::com_publish(ppv, static_cast<IUnknown *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1) + 1u; }
    [[gnu::noinline]] ULONG WINAPI Release() override {
        ULONG r = (ULONG)ref_.fetch_sub(1) - 1u;
        if (r == 0) {
            JsContextObj *valid = nullptr;
            if (ctx_ && is_valid_context<true>(ctx_, &valid)) valid->enumerating_heap = false;
            delete this;
        }
        return r;
    }
};

static WINAPI JsErrorCode tt_JsEnumerateHeap(void **enumerator)
{
    if (!tt::com_clear(enumerator)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    if (ctx->enumerating_heap) return JsErrorHeapEnumInProgress;
    auto *he = new (std::nothrow) JsHeapEnumObj(ctx);
    if (!he) return JsErrorOutOfMemory;
    ctx->enumerating_heap = true;
    return tt::com_publish_owned(enumerator, static_cast<IUnknown *>(he), he) == S_OK ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsIsEnumeratingHeap(bool *isEnumeratingHeap)
{
    if (!p3c_poke_bool(isEnumeratingHeap, false)) return JsErrorNullArgument;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, true);
    if (e != JsNoError) return e;
    return p3c_poke_bool(isEnumeratingHeap, ctx->enumerating_heap) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsValueToVariant(JsValueRef object, VARIANT *variant)
{
    if (!variant || !tt_mem_writable(variant, sizeof(*variant))) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(object, &v)) return JsErrorInvalidArgument;
    VARIANT out_v;
    tt_VariantInit(&out_v);
    switch (v->type) {
    case JsUndefined: out_v.vt = VT_EMPTY; break;
    case JsNull:      out_v.vt = VT_NULL;  break;
    case JsBoolean:   out_v.vt = VT_BOOL;  out_v.boolVal = v->bool_val ? VARIANT_TRUE : VARIANT_FALSE; break;
    case JsNumber:    out_v.vt = VT_R8;    out_v.dblVal = v->num_val; break;
    case JsString: {
        BSTR b = tt_alloc_bstr(v->str_val);
        if (!b && !v->str_val.empty()) return JsErrorOutOfMemory;
        out_v.vt = VT_BSTR;
        out_v.bstrVal = b;
        break;
    }
    default: {
        IUnknown *unk = v->inspectable;
        if (unk && !tt::com_addref_safe(unk)) return JsErrorInvalidArgument;
        out_v.vt = VT_UNKNOWN;
        out_v.punkVal = unk;
        break;
    }
    }
    if (!tt_poke_copy(variant, &out_v, sizeof(out_v))) {
        if (out_v.vt == VT_UNKNOWN && out_v.punkVal) tt::com_release_safe(out_v.punkVal);
        else if (out_v.vt == VT_BSTR && out_v.bstrVal) tt_SysFreeString(out_v.bstrVal);
        return JsErrorNullArgument;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsVariantToValue(VARIANT *variant, JsValueRef *value)
{
    if (!variant || !value || !tt_mem_readable(variant, sizeof(*variant)) || !tt_mem_writable(value, sizeof(*value)))
        return JsErrorNullArgument;
    VARIANT vsnap;
    if (!tt_peek_copy(&vsnap, variant, sizeof(vsnap))) return JsErrorNullArgument;
    if (!tt::com_clear(value)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *out_val = nullptr;
    switch (vsnap.vt) {
    case VT_EMPTY: out_val = ctx->val_undef; break;
    case VT_NULL:  out_val = ctx->val_null;  break;
    case VT_BOOL:  out_val = vsnap.boolVal ? ctx->val_true : ctx->val_false; break;
    case VT_I1:    out_val = js_make_number(ctx, (double)vsnap.cVal);   break;
    case VT_UI1:   out_val = js_make_number(ctx, (double)vsnap.bVal);   break;
    case VT_I2:    out_val = js_make_number(ctx, (double)vsnap.iVal);   break;
    case VT_UI2:   out_val = js_make_number(ctx, (double)vsnap.uiVal);  break;
    case VT_I4:    out_val = js_make_number(ctx, (double)vsnap.lVal);   break;
    case VT_UI4:   out_val = js_make_number(ctx, (double)vsnap.ulVal);  break;
    case VT_INT:   out_val = js_make_number(ctx, (double)vsnap.intVal); break;
    case VT_UINT:  out_val = js_make_number(ctx, (double)vsnap.uintVal);break;
    case VT_R4:    out_val = js_make_number(ctx, (double)vsnap.fltVal); break;
    case VT_R8:    out_val = js_make_number(ctx, vsnap.dblVal);         break;
    case VT_BSTR: {
        JsOwn<std::u16string> s;
        if (!s) return JsErrorOutOfMemory;
        if (vsnap.bstrVal && !read_guest_wstr(vsnap.bstrVal, s.p)) return JsErrorInvalidArgument;
        out_val = js_make_string(ctx, *s);
        break;
    }
    case VT_UNKNOWN:
    case VT_DISPATCH: {
        IUnknown *unk = (IUnknown *)vsnap.punkVal;
        if (unk && !tt_probe_com_iface(unk, 3, true)) return JsErrorInvalidArgument;
        JsValueObj *ov = js_alloc_value(ctx, JsObject);
        if (!ov) return JsErrorOutOfMemory;
        if (unk && !tt::com_addref_safe(unk)) return JsErrorInvalidArgument;
        ov->inspectable = unk;
        out_val = ov;
        break;
    }
    default: return JsErrorInvalidArgument;
    }
    if (!out_val) return JsErrorOutOfMemory;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), out_val) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsInspectableToObject(IUnknown *inspectable, JsValueRef *value)
{
    if (!inspectable || !tt::com_clear(value)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    if (!tt_probe_com_iface(inspectable, 3, true)) return JsErrorInvalidArgument;
    JsValueObj *ov = js_alloc_value(ctx, JsObject);
    if (!ov) return JsErrorOutOfMemory;
    if (!tt::com_addref_safe(inspectable)) return JsErrorInvalidArgument;
    ov->inspectable = inspectable;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), ov) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsObjectToInspectable(JsValueRef value, IUnknown **inspectable)
{
    if (!tt::com_clear(inspectable)) return JsErrorNullArgument;
    JsRtPin rt_pin;
    JsContextObj *ctx = nullptr;
    JsErrorCode e = require_current_ctx(&ctx, false, &rt_pin);
    if (e != JsNoError) return e;
    JsValueObj *v = nullptr;
    if (!is_valid_value(value, &v) || !is_object_type(v->type)) return JsErrorInvalidArgument;
    IUnknown *insp = v->inspectable;
    if (!insp || !tt::com_addref_safe(insp)) return JsErrorInvalidArgument;
    return tt::com_publish_guest_owned(inspectable, insp) == S_OK ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsCreateThreadService(JsThreadServiceCallback threadServiceCallback, void **threadService)
{
    if (!tt::com_clear(threadService)) return JsErrorNullArgument;
    auto *svc = (JsThreadServiceCallback *)tt_heap_alloc(sizeof(JsThreadServiceCallback), true);
    if (!svc) return JsErrorOutOfMemory;
    *svc = threadServiceCallback;
    if (!tt::com_poke_ptr_ms(threadService, (void *)svc)) {
        tt_heap_free(svc);
        return JsErrorNullArgument;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsVarAddRef(void *var)
{
    return tt_JsAddRef(var, nullptr);
}

static WINAPI JsErrorCode tt_JsVarRelease(void *var)
{
    return tt_JsRelease(var, nullptr);
}

static WINAPI JsErrorCode tt_JsVarToExtension(void *var, void **extension)
{
    if (!tt::com_clear(extension)) return JsErrorNullArgument;
    JsValueObj *v = nullptr;
    if (!is_valid_value(var, &v)) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(extension, v->has_ext_data ? v->ext_data : (void *)v) ? JsNoError : JsErrorNullArgument;
}

static WINAPI JsErrorCode tt_JsVarToScriptDirect(void *var, void **scriptDirect)
{
    if (!tt::com_clear(scriptDirect)) return JsErrorNullArgument;
    JsValueObj *v = nullptr;
    if (!is_valid_value(var, &v)) return JsErrorInvalidArgument;
    return tt::com_poke_ptr_ms(scriptDirect, (void *)v) ? JsNoError : JsErrorNullArgument;
}

/* ---- Internal Chakra Engine / Background Parse / JIT Server / Diag ---- */

class ChakraEngineComObj final : public IUnknown {
    std::atomic<LONG> ref_{1};
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_POINTER;
        if (g == IID_IUnknown) return tt::com_publish(ppv, static_cast<IUnknown *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1) + 1u; }
    [[gnu::noinline]] ULONG WINAPI Release() override {
        ULONG r = (ULONG)ref_.fetch_sub(1) - 1u;
        if (r == 0) delete this;
        return r;
    }
};

static WINAPI TT_NOSP HRESULT tt_CreateChakraEngine(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    auto *eng = new (std::nothrow) ChakraEngineComObj();
    if (!eng) return E_OUTOFMEMORY;
    HRESULT hr = eng->QueryInterface(g, ppv);
    eng->Release();
    return hr;
}

static WINAPI HRESULT tt_DumpDiagInfo(void *ctx, DWORD flags)
{
    (void)flags;
    uint32_t cnt = 0;
    {
        JsState &st = js_state();
        tt::ScopedLock lk(st.mu);
        st.diag_dump_count++;
        cnt = (uint32_t)st.runtimes.size();
    }
    if (ctx && tt_mem_writable(ctx, sizeof(uint32_t)))
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ctx), cnt);
    return S_OK;
}

static WINAPI JsErrorCode tt_JsQueueBackgroundParse(void *parseCtx, void *scriptInfo, DWORD *cookie)
{
    if (!tt::com_poke_u32_ms(cookie, 0u)) return JsErrorNullArgument;
    if (!parseCtx) return JsErrorInvalidArgument;
    DWORD id = 0;
    {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.bg_jobs)) return JsErrorOutOfMemory;
        do {
            id = st.next_bg_cookie++;
            if (id == 0) id = st.next_bg_cookie++;
        } while (st.bg_jobs.count(id));
        st.bg_jobs[id] = { id, parseCtx, scriptInfo, true };
    }
    if (!tt::com_poke_u32_ms(cookie, id)) {
        JsState &st = js_state();
        tt::SysvScopedLock lk(st.mu);
        st.bg_jobs.erase(id);
        return JsErrorNullArgument;
    }
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsDiscardBackgroundParse(DWORD cookie, void *buffer)
{
    (void)buffer;
    if (cookie == 0) return JsErrorInvalidArgument;
    JsState &st = js_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.bg_jobs.find(cookie);
    if (it == st.bg_jobs.end()) return JsErrorInvalidArgument;
    st.bg_jobs.erase(it);
    return JsNoError;
}

static WINAPI JsErrorCode tt_JsInitializeJITServer(HANDLE processHandle, void *serverSecurityDescriptor, void *connectionInfo)
{
    (void)serverSecurityDescriptor; (void)connectionInfo;
    if (!processHandle) return JsErrorNullArgument;
    JsState &st = js_state();
    tt::ScopedLock lk(st.mu);
    st.jit_server_init = true;
    st.jit_server_proc = processHandle;
    return JsNoError;
}

/* ---- MemProtectHeap (18 exports) ---- */

struct MemProtectHeapObj {
    static constexpr uint32_t kMagic = 0x4D504850u; /* 'MPHP' */
    std::atomic<uint32_t> refs{1};
    uint32_t magic = kMagic;
    uint64_t gen = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD flags = 0;
    bool destroyed = false;
    bool collection_disabled = false;
    uint32_t collect_count = 0;
    size_t total_bytes = 0;
    std::unordered_map<void *, size_t> allocs;
    std::unordered_map<void *, size_t> root_sections;
    std::unordered_set<uintptr_t> protected_threads;

    ~MemProtectHeapObj() {
        for (auto &kv : allocs) tt_heap_free(kv.first);
        allocs.clear();
        pthread_mutex_destroy(&mu);
        magic = 0;
    }
};

struct MphPtr {
    MemProtectHeapObj *p = nullptr;
    MphPtr() = default;
    MphPtr(std::nullptr_t) {}
    explicit MphPtr(MemProtectHeapObj *raw) : p(raw) {}
    MphPtr(const MphPtr &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    MphPtr(MphPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~MphPtr() { reset(); }
    MphPtr &operator=(const MphPtr &o)
    {
        if (p != o.p) { if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed); reset(o.p); }
        return *this;
    }
    MphPtr &operator=(MphPtr &&o) noexcept
    {
        if (this != &o) { MemProtectHeapObj *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(MemProtectHeapObj *raw = nullptr)
    {
        MemProtectHeapObj *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    MemProtectHeapObj *get() const { return p; }
    MemProtectHeapObj *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

struct MemProtectRegistry {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<HANDLE, MphPtr> heaps;
    uint64_t next_gen = 0;
    ~MemProtectRegistry() { pthread_mutex_destroy(&mu); }
};

static MemProtectRegistry *g_mph_reg = nullptr;
static WINAPI __attribute__((noinline, cold)) MemProtectRegistry *mph_reg_init_slow()
{
    alignas(MemProtectRegistry) static unsigned char storage[sizeof(MemProtectRegistry)];
    static auto *r = new (storage) MemProtectRegistry();
    __atomic_store_n(&g_mph_reg, r, __ATOMIC_RELEASE);
    return r;
}
static inline MemProtectRegistry &mph_reg()
{
    MemProtectRegistry *r = __atomic_load_n(&g_mph_reg, __ATOMIC_ACQUIRE);
    return __builtin_expect(r != nullptr, 1) ? *r : *mph_reg_init_slow();
}

static MphPtr get_mph(HANDLE h)
{
    if (!h) return nullptr;
    MemProtectRegistry &r = mph_reg();
    tt::SysvScopedLock lk(r.mu);
    auto it = r.heaps.find(h);
    if (it == r.heaps.end() || !it->second || it->second->magic != MemProtectHeapObj::kMagic)
        return nullptr;
    return it->second;
}

static WINAPI HRESULT tt_MemProtectHeapCreate(HANDLE *phHeap, DWORD flags)
{
    if (!tt::com_clear(phHeap)) return E_POINTER;
    MphPtr h(new (std::nothrow) MemProtectHeapObj());
    if (!h) return E_OUTOFMEMORY;
    h->flags = flags;
    HANDLE handle = (HANDLE)h.get();
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        MemProtectRegistry &r = mph_reg();
        tt::SysvScopedLock lk(r.mu);
        if (tt::try_hash_insert_probe(r.heaps)) {
            my_gen = ++r.next_gen;
            h->gen = my_gen;
            r.heaps[handle] = std::move(h);
            ins_ok = true;
        }
    }
    if (!ins_ok) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phHeap), handle)) {
        MphPtr drop;
        {
            MemProtectRegistry &r = mph_reg();
            tt::SysvScopedLock lk(r.mu);
            auto it = r.heaps.find(handle);
            if (it != r.heaps.end() && it->second && it->second->gen == my_gen) {
                drop = std::move(it->second);
                r.heaps.erase(it);
            }
        }
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI BOOL tt_MemProtectHeapDestroy(HANDLE hHeap)
{
    MphPtr h;
    {
        MemProtectRegistry &r = mph_reg();
        tt::SysvScopedLock lk(r.mu);
        auto it = r.heaps.find(hHeap);
        if (it == r.heaps.end()) return FALSE;
        h = std::move(it->second);
        r.heaps.erase(it);
    }
    if (h) {
        tt::SysvScopedLock lk(h->mu);
        h->destroyed = true;
    }
    h.reset();
    return TRUE;
}

static void *mph_alloc_common(HANDLE hHeap, size_t size)
{
    auto h = get_mph(hHeap);
    if (!h) return nullptr;
    void *p = tt_heap_alloc(size ? size : 1u, true);
    if (!p) return nullptr;
    bool dead = false;
    {
        tt::SysvScopedLock lk(h->mu);
        if (h->destroyed || (!h->allocs.count(p) && !tt::try_hash_insert_probe(h->allocs))) {
            dead = true;
        } else {
            h->allocs[p] = size;
            h->total_bytes += size;
        }
    }
    if (dead) { tt_heap_free(p); return nullptr; }
    return p;
}

static void *mph_realloc_common(HANDLE hHeap, void *ptr, size_t size)
{
    auto h = get_mph(hHeap);
    if (!h) return nullptr;
    if (!ptr) return mph_alloc_common(hHeap, size);
    tt::UnwindLock lk(h->mu);
    if (h->destroyed) return nullptr;
    auto it = h->allocs.find(ptr);
    if (it == h->allocs.end()) return nullptr;
    size_t old_sz = it->second;
    void *np = tt_heap_realloc(ptr, size ? size : 1u, true);
    if (!np) return nullptr;
    size_t base = (h->total_bytes >= old_sz) ? (h->total_bytes - old_sz) : 0;
    if (np == ptr) {
        it->second = size;
    } else {
        auto dst = h->allocs.find(np);
        if (dst != h->allocs.end()) {
            base = (base >= dst->second) ? (base - dst->second) : 0;
            dst->second = size;
            h->allocs.erase(it);
        } else {
            auto nh = h->allocs.extract(it);
            nh.key() = np;
            nh.mapped() = size;
            h->allocs.insert(std::move(nh));
        }
    }
    h->total_bytes = base + size;
    return np;
}

static WINAPI void *tt_MemProtectHeapRootAlloc(HANDLE hHeap, size_t size)                  { return mph_alloc_common(hHeap, size); }
static WINAPI void *tt_MemProtectHeapRootAllocLeaf(HANDLE hHeap, size_t size)              { return mph_alloc_common(hHeap, size); }
static WINAPI void *tt_MemProtectHeapRootRealloc(HANDLE hHeap, void *ptr, size_t size)     { return mph_realloc_common(hHeap, ptr, size); }
static WINAPI void *tt_MemProtectHeapRootReallocLeaf(HANDLE hHeap, void *ptr, size_t size) { return mph_realloc_common(hHeap, ptr, size); }

static WINAPI BOOL tt_MemProtectHeapUnrootAndZero(HANDLE hHeap, void *ptr)
{
    auto h = ptr ? get_mph(hHeap) : nullptr;
    if (!h) return FALSE;
    size_t sz = 0;
    {
        tt::SysvScopedLock lk(h->mu);
        auto it = h->allocs.find(ptr);
        if (it == h->allocs.end()) return FALSE;
        sz = it->second;
        h->allocs.erase(it);
        h->total_bytes = (h->total_bytes >= sz) ? (h->total_bytes - sz) : 0;
    }
    if (sz && tt_mem_writable(ptr, sz)) (void)tt_poke_zero(ptr, sz);
    tt_heap_free(ptr);
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapIsValidObject(HANDLE hHeap, void *ptr)
{
    auto h = ptr ? get_mph(hHeap) : nullptr;
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    return h->allocs.find(ptr) != h->allocs.end() ? TRUE : FALSE;
}

static WINAPI size_t tt_MemProtectHeapMemSize(HANDLE hHeap, void *ptr)
{
    auto h = ptr ? get_mph(hHeap) : nullptr;
    if (!h) return 0;
    tt::SysvScopedLock lk(h->mu);
    auto it = h->allocs.find(ptr);
    return (it != h->allocs.end()) ? it->second : 0;
}

static WINAPI BOOL tt_MemProtectHeapCollect(HANDLE hHeap, DWORD flags)
{
    (void)flags;
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    if (!h->collection_disabled) h->collect_count++;
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapDisableCollection(HANDLE hHeap)
{
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    h->collection_disabled = true;
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapSynchronizeWithCollector(HANDLE hHeap)
{
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    h->collect_count++;
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapAddRootSection(HANDLE hHeap, void *start, size_t size)
{
    auto h = start ? get_mph(hHeap) : nullptr;
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    if (h->root_sections.find(start) == h->root_sections.end() &&
        !tt::try_hash_insert_probe(h->root_sections))
        return FALSE;
    h->root_sections[start] = size;
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapRemoveRootSection(HANDLE hHeap, void *start)
{
    auto h = start ? get_mph(hHeap) : nullptr;
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    return h->root_sections.erase(start) > 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_MemProtectHeapReportHeapSize(HANDLE hHeap, size_t *outSize)
{
    if (!p3c_poke_size(outSize, 0)) return FALSE;
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    size_t total = 0;
    {
        tt::SysvScopedLock lk(h->mu);
        total = h->total_bytes;
    }
    return p3c_poke_size(outSize, total) ? TRUE : FALSE;
}

static WINAPI BOOL tt_MemProtectHeapProtectCurrentThread(HANDLE hHeap)
{
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    uintptr_t self = (uintptr_t)pthread_self();
    if (h->protected_threads.find(self) == h->protected_threads.end()) {
        if (!tt::try_hash_insert_probe(h->protected_threads)) return FALSE;
        h->protected_threads.insert(self);
    }
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapUnprotectCurrentThread(HANDLE hHeap)
{
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    h->protected_threads.erase((uintptr_t)pthread_self());
    return TRUE;
}

static WINAPI BOOL tt_MemProtectHeapNotifyCurrentThreadDetach(HANDLE hHeap)
{
    auto h = get_mph(hHeap);
    if (!h) return FALSE;
    tt::SysvScopedLock lk(h->mu);
    h->protected_threads.erase((uintptr_t)pthread_self());
    return TRUE;
}

/* ---- RecyclerNativeHeap (12 exports) ---- */

struct RecyclerAllocRec {
    void *base = nullptr;
    size_t size = 0;
    uint32_t root_ref = 1;
    bool alive = true;
    void (WINAPI *finalizer)(void *) = nullptr;
};

struct RecyclerWeakRefObj {
    static constexpr uint32_t kMagic = 0x52435752u; /* 'RCWR' */
    uint32_t magic = kMagic;
    void *target = nullptr;
    bool cleaned_up = false;
};

struct RecyclerNativeState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int64_t external_mem = 0;
    std::unordered_map<void *, RecyclerAllocRec> allocs;
    std::unordered_set<RecyclerWeakRefObj *> weaks;
    ~RecyclerNativeState() { pthread_mutex_destroy(&mu); }
};

static RecyclerNativeState *g_rnh_state = nullptr;
static WINAPI __attribute__((noinline, cold)) RecyclerNativeState *rnh_state_init_slow()
{
    alignas(RecyclerNativeState) static unsigned char storage[sizeof(RecyclerNativeState)];
    static auto *s = new (storage) RecyclerNativeState();
    __atomic_store_n(&g_rnh_state, s, __ATOMIC_RELEASE);
    return s;
}
static inline RecyclerNativeState &rnh_state()
{
    RecyclerNativeState *s = __atomic_load_n(&g_rnh_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *rnh_state_init_slow();
}

static void *rnh_alloc_impl(void *heap, size_t size, void (WINAPI *finalizer)(void *))
{
    (void)heap;
    if (finalizer && !tt_code_callable((const void *)finalizer)) return nullptr;
    void *p = tt_heap_alloc(size ? size : 1u, true);
    if (!p) return nullptr;
    bool ins_ok = false;
    {
        RecyclerNativeState &s = rnh_state();
        tt::SysvScopedLock lk(s.mu);
        if (s.allocs.count(p) || tt::try_hash_insert_probe(s.allocs)) {
            s.allocs[p] = { p, size, 1u, true, finalizer };
            ins_ok = true;
        }
    }
    if (!ins_ok) { tt_heap_free(p); return nullptr; }
    return p;
}

static WINAPI void *tt_RecyclerNativeHeapAllocLeaf(void *heap, size_t size)
{
    return rnh_alloc_impl(heap, size, nullptr);
}

static WINAPI void *tt_RecyclerNativeHeapAllocLeafFinalized(void *heap, size_t size, void (WINAPI *finalizer)(void *))
{
    return rnh_alloc_impl(heap, size, finalizer);
}

static WINAPI void *tt_RecyclerNativeHeapAllocTraced(void *heap, size_t size)
{
    return rnh_alloc_impl(heap, size, nullptr);
}

static WINAPI void *tt_RecyclerNativeHeapAllocTracedFinalized(void *heap, size_t size, void (WINAPI *finalizer)(void *))
{
    return rnh_alloc_impl(heap, size, finalizer);
}

static WINAPI BOOL tt_RecyclerNativeHeapAddExternalMemoryUsage(void *heap, intptr_t delta)
{
    (void)heap;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    int64_t next = s.external_mem + (int64_t)delta;
    s.external_mem = next < 0 ? 0 : next;
    return TRUE;
}

struct RnhCollectState {
    std::vector<std::pair<void *, void (WINAPI *)(void *)>> to_free;
};

static void rnh_collect_cleanup(void *p)
{
    auto *cs = static_cast<RnhCollectState *>(p);
    if (!cs) return;
    for (auto &item : cs->to_free) {
        if (item.first) tt_heap_free(item.first);
    }
    delete cs;
}

static WINAPI BOOL tt_RecyclerNativeHeapCollectGarbageInThread(void *heap)
{
    (void)heap;
    auto *cs = new (std::nothrow) RnhCollectState();
    if (!cs) return FALSE;
    bool oom = false;
    {
        RecyclerNativeState &s = rnh_state();
        tt::SysvScopedLock lk(s.mu);
        size_t cnt = 0;
        for (const auto &kv : s.allocs) if (kv.second.root_ref == 0) cnt++;
        if (cnt > 0 && !tt::try_vec_grow(cs->to_free, cnt)) {
            oom = true;
        } else {
            for (auto it = s.allocs.begin(); it != s.allocs.end(); ) {
                if (it->second.root_ref == 0) {
                    cs->to_free.push_back({it->first, it->second.finalizer});
                    for (RecyclerWeakRefObj *w : s.weaks) {
                        if (w->target == it->first) { w->target = nullptr; w->cleaned_up = true; }
                    }
                    it = s.allocs.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
    if (oom) { delete cs; return FALSE; }
    tt::UnwindUndo undo(cs, rnh_collect_cleanup);
    for (auto &item : cs->to_free) {
        if (item.second && tt_code_callable((const void *)item.second)) { tt::AppCall ac; item.second(item.first); }
        void *ptr = item.first;
        item.first = nullptr;
        if (ptr) tt_heap_free(ptr);
    }
    undo.end();
    delete cs;
    return TRUE;
}

static WINAPI void *tt_RecyclerNativeHeapCreateWeakReference(void *heap, void *obj)
{
    (void)heap;
    if (!obj) return nullptr;
    RecyclerNativeState &s = rnh_state();
    auto *w = new (std::nothrow) RecyclerWeakRefObj();
    if (!w) return nullptr;
    bool ins_ok = false;
    {
        tt::SysvScopedLock lk(s.mu);
        if (tt::try_hash_insert_probe(s.weaks)) {
            if (s.allocs.find(obj) == s.allocs.end()) {
                w->target = nullptr;
                w->cleaned_up = true;
            } else {
                w->target = obj;
                w->cleaned_up = false;
            }
            s.weaks.insert(w);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete w; return nullptr; }
    return (void *)w;
}

static WINAPI void *tt_RecyclerNativeHeapGetRealAddressFromInterior(void *heap, void *interior)
{
    (void)heap;
    if (!interior) return nullptr;
    uintptr_t addr = (uintptr_t)interior;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    for (const auto &kv : s.allocs) {
        uintptr_t base = (uintptr_t)kv.second.base;
        size_t sz = kv.second.size ? kv.second.size : 1u;
        if (addr >= base && addr < base + sz) return kv.second.base;
    }
    return nullptr;
}

static WINAPI void *tt_RecyclerNativeHeapGetStrongReference(void *weakRef)
{
    if (!weakRef) return nullptr;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    auto *w = (RecyclerWeakRefObj *)weakRef;
    if (s.weaks.find(w) == s.weaks.end() || w->magic != RecyclerWeakRefObj::kMagic) return nullptr;
    return w->cleaned_up ? nullptr : w->target;
}

static WINAPI BOOL tt_RecyclerNativeHeapHasWeakReferenceCleanupOccurred(void *weakRef)
{
    if (!weakRef) return TRUE;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    auto *w = (RecyclerWeakRefObj *)weakRef;
    if (s.weaks.find(w) == s.weaks.end() || w->magic != RecyclerWeakRefObj::kMagic) return TRUE;
    return w->cleaned_up ? TRUE : FALSE;
}

static WINAPI BOOL tt_RecyclerNativeHeapRootAddRef(void *heap, void *obj)
{
    (void)heap;
    if (!obj) return FALSE;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    auto it = s.allocs.find(obj);
    if (it == s.allocs.end()) return FALSE;
    it->second.root_ref++;
    return TRUE;
}

static WINAPI BOOL tt_RecyclerNativeHeapRootRelease(void *heap, void *obj)
{
    (void)heap;
    if (!obj) return FALSE;
    RecyclerNativeState &s = rnh_state();
    tt::ScopedLock lk(s.mu);
    auto it = s.allocs.find(obj);
    if (it == s.allocs.end() || it->second.root_ref == 0) return FALSE;
    it->second.root_ref--;
    return TRUE;
}

/* ---- chakra.dll COM Plumbing ---- */
static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_C = (HRESULT)0x80040111u;

static WINAPI HRESULT tt_chakra_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_chakra_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(*rclsid)) || !tt_mem_readable(riid, sizeof(*riid)))
        return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_C;
}
static WINAPI HRESULT tt_chakra_DllRegisterServer(void)   { return S_OK; }
static WINAPI HRESULT tt_chakra_DllUnregisterServer(void) { return S_OK; }

/* ==================================================================
 * 2. npptools.dll (60 exports)
 * ================================================================== */

static constexpr DWORD NMERR_SUCCESS_                    = 0u;
static constexpr DWORD NMERR_BUFFER_TOO_SMALL_           = 6u;
static constexpr DWORD NMERR_LOCKED_                     = 14u;
static constexpr DWORD NMERR_FILE_NOT_FOUND_             = 18u;
static constexpr DWORD NMERR_OUT_OF_MEMORY_              = 19u;
static constexpr DWORD NMERR_NOT_LOCKED_                 = 23u;
static constexpr DWORD NMERR_INVALID_PARAMETER_          = 46u;
static constexpr DWORD NMERR_BLOB_NOT_INITIALIZED_       = 1000u;
static constexpr DWORD NMERR_INVALID_BLOB_               = 1001u;
static constexpr DWORD NMERR_BLOB_ENTRY_ALREADY_EXISTS_  = 1003u;
static constexpr DWORD NMERR_BLOB_ENTRY_DOES_NOT_EXIST_  = 1004u;
static constexpr DWORD NMERR_BLOB_OWNER_NOT_FOUND_       = 1006u;
static constexpr DWORD NMERR_BLOB_CATEGORY_NOT_FOUND_    = 1007u;
static constexpr DWORD NMERR_UNKNOWN_CATEGORY_           = 1008u;
static constexpr DWORD NMERR_UNKNOWN_TAG_                = 1009u;
static constexpr DWORD NMERR_BLOB_CONVERSION_ERROR_      = 1010u;
static constexpr DWORD NMERR_NO_INTERFACE_               = 3000u;
static constexpr DWORD NMERR_NO_NPPS_                    = 3016u;
static constexpr DWORD NMERR_NO_MATCHING_NPPS_           = 3017u;
static constexpr DWORD NMERR_NO_NPP_SELECTED_            = 3018u;

static constexpr DWORD MAC_TYPE_ETHERNET_                = 1u;
static constexpr DWORD MAC_TYPE_TOKENRING_               = 2u;
static constexpr DWORD MAC_TYPE_FDDI_                    = 3u;
static constexpr DWORD MAC_TYPE_ATM_                     = 4u;
static constexpr DWORD NETWORKINFO_FLAGS_REMOTE_NAL_     = 0x00000004u;

typedef void *HBLOB;
typedef HANDLE HKEY;

#pragma pack(push, 1)
struct NppBlobTable {
    DWORD dwNumBlobs;
    HBLOB hBlobs[1];
};

struct NppNetworkInfo {
    BYTE  PermanentAddr[6];
    BYTE  CurrentAddr[6];
    BYTE  OtherAddress[6];
    DWORD LinkSpeed;
    DWORD MacType;
    DWORD MaxFrameSize;
    DWORD Flags;
    DWORD TimestampScaleFactor;
    BYTE  NodeName[32];
    BOOL  PModeSupported;
    BYTE  Comment[32];
};

struct NppAddress {
    DWORD Type;
    BYTE  Raw[16];
    DWORD Flags;
};

struct NppAddressPair {
    WORD       AddressFlags;
    WORD       NalReserved;
    NppAddress DstAddress;
    NppAddress SrcAddress;
};

struct NppAddressTable {
    DWORD          nAddressPairs;
    NppAddressPair AddressPair[8];
};

struct NppPatternMatch {
    DWORD Flags;
    BYTE  OffsetBasis;
    BYTE  Reserved[3];
    WORD  Offset;
    WORD  Length;
    BYTE  PatternToMatch[16];
};

struct NppTrigger {
    BOOL            TriggerActive;
    BYTE            TriggerType;
    BYTE            TriggerAction;
    DWORD           TriggerFlags;
    NppPatternMatch TriggerPatternMatch;
    DWORD           TriggerBufferSize;
    DWORD           Reserved;
    char            TriggerCommandLine[260];
};
#pragma pack(pop)

struct NppBlobObj {
    static constexpr uint32_t kMagic = 0x4E505042u; /* 'NPPB' */
    uint32_t magic = kMagic;
    uint64_t gen = 0;
    uint32_t lock_count = 0;

    /* owner_lower -> cat_lower -> tag_lower -> {orig_owner, orig_cat, orig_tag, values} */
    struct Entry {
        std::string owner;
        std::string category;
        std::string tag;
        std::vector<std::string> values;
    };
    std::map<std::string, std::map<std::string, std::map<std::string, Entry>>> data;

    /* Structured NPP payloads */
    bool has_netinfo = false;
    NppNetworkInfo netinfo{};
    bool has_addr_filter = false;
    NppAddressTable addr_filter{};
    bool has_etype_sap = false;
    std::vector<uint8_t> sap_table;
    std::vector<uint16_t> etype_table;
    DWORD etype_sap_flags = 0;
    bool has_pattern_filter = false;
    std::vector<uint8_t> pattern_expr;
    bool has_trigger = false;
    NppTrigger trigger{};

    /* Guest-readable string pointers returned by GetStringFromBlob / GetStringsFromBlob */
    std::vector<void *> guest_ptrs;

    void free_guest_ptrs() {
        for (void *p : guest_ptrs) tt_heap_free(p);
        guest_ptrs.clear();
    }
    char *intern_guest_str(const std::string &s) {
        char *p = (char *)tt_heap_alloc(s.size() + 1u, false);
        if (!p) return nullptr;
        if (!s.empty()) memcpy(p, s.data(), s.size());
        p[s.size()] = '\0';
        guest_ptrs.push_back(p);
        return p;
    }
    ~NppBlobObj() {
        free_guest_ptrs();
        magic = 0;
    }
};

struct NppEventRecord {
    HMODULE hinst = nullptr;
    WORD type = 0;
    DWORD id = 0;
    std::vector<std::string> inserts;
    std::vector<uint8_t> payload;
};

struct NppToolsState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<NppBlobObj *> blobs;
    uint64_t next_blob_gen = 0;

    /* NmHeap state */
    size_t heap_max_size = SIZE_MAX;
    size_t heap_cur_size = 0;
    std::unordered_map<void *, size_t> heap_allocs;
    std::unordered_set<void *> used_entries;

    /* Event system state */
    std::vector<NppEventRecord> events;

    ~NppToolsState() { pthread_mutex_destroy(&mu); }
};

static NppToolsState *g_npp_state = nullptr;
static WINAPI __attribute__((noinline, cold)) NppToolsState *npp_state_init_slow()
{
    alignas(NppToolsState) static unsigned char storage[sizeof(NppToolsState)];
    static auto *s = new (storage) NppToolsState();
    __atomic_store_n(&g_npp_state, s, __ATOMIC_RELEASE);
    return s;
}
static inline NppToolsState &npp_state()
{
    NppToolsState *s = __atomic_load_n(&g_npp_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *npp_state_init_slow();
}

static bool npp_valid_blob_locked(NppToolsState &s, HBLOB h, NppBlobObj **out)
{
    if (!h) return false;
    auto *b = (NppBlobObj *)h;
    if (s.blobs.find(b) == s.blobs.end() || b->magic != NppBlobObj::kMagic) return false;
    *out = b;
    return true;
}

static bool npp_try_lower(std::string_view in, std::string &out) noexcept
{
    out.clear();
    if (!tt::try_str_reserve(out, in.size())) return false;
    for (char c : in)
        out.push_back((c >= 'A' && c <= 'Z') ? (char)(c + 32) : c);
    return true;
}

static bool npp_set_str_locked(NppBlobObj *b, std::string_view own, std::string_view cat,
                               std::string_view tag, std::string_view val)
{
    std::string ol, cl, tl, own_c, cat_c, tag_c, val_c;
    std::vector<std::string> vals_c;
    if (!npp_try_lower(own, ol) || !npp_try_lower(cat, cl) || !npp_try_lower(tag, tl) ||
        !tt::try_str_reserve(own_c, own.size()) || !tt::try_str_reserve(cat_c, cat.size()) ||
        !tt::try_str_reserve(tag_c, tag.size()) || !tt::try_str_reserve(val_c, val.size()) ||
        !tt::try_vec_grow(vals_c, 1u))
        return false;
    own_c.assign(own.data(), own.size());
    cat_c.assign(cat.data(), cat.size());
    tag_c.assign(tag.data(), tag.size());
    val_c.assign(val.data(), val.size());
    vals_c.push_back(std::move(val_c));

    auto io = b->data.find(ol);
    size_t probe_bytes = 0;
    using OwnerMap = decltype(b->data);
    using CatMap = OwnerMap::mapped_type;
    using TagMap = CatMap::mapped_type;
    constexpr size_t kOwnNode = sizeof(OwnerMap::value_type) + sizeof(void *) * 4u + 64u;
    constexpr size_t kCatNode = sizeof(CatMap::value_type) + sizeof(void *) * 4u + 64u;
    constexpr size_t kTagNode = sizeof(TagMap::value_type) + sizeof(void *) * 4u + 64u;
    if (io == b->data.end()) {
        probe_bytes = kOwnNode + kCatNode + kTagNode;
    } else {
        auto ic = io->second.find(cl);
        if (ic == io->second.end()) {
            probe_bytes = kCatNode + kTagNode;
        } else if (ic->second.find(tl) == ic->second.end()) {
            probe_bytes = kTagNode;
        }
    }
    if (probe_bytes > 0 && !tt::try_alloc_probe(probe_bytes)) return false;

    if (io == b->data.end()) io = b->data.emplace(std::move(ol), CatMap{}).first;
    auto ic = io->second.find(cl);
    if (ic == io->second.end()) ic = io->second.emplace(std::move(cl), TagMap{}).first;
    auto it = ic->second.find(tl);
    if (it == ic->second.end()) it = ic->second.emplace(std::move(tl), NppBlobObj::Entry{}).first;
    auto &e = it->second;
    e.owner = std::move(own_c);
    e.category = std::move(cat_c);
    e.tag = std::move(tag_c);
    e.values = std::move(vals_c);
    return true;
}

static bool npp_get_str_locked(NppBlobObj *b, std::string_view own, std::string_view cat,
                               std::string_view tag, std::string *out)
{
    std::string ol, cl, tl;
    if (!npp_try_lower(own, ol) || !npp_try_lower(cat, cl) || !npp_try_lower(tag, tl)) return false;
    auto io = b->data.find(ol);
    if (io == b->data.end()) return false;
    auto ic = io->second.find(cl);
    if (ic == io->second.end()) return false;
    auto it = ic->second.find(tl);
    if (it == ic->second.end() || it->second.values.empty()) return false;
    if (!tt::try_str_reserve(*out, it->second.values[0].size())) return false;
    *out = it->second.values[0];
    return true;
}

/* ---- Blob Lifecycle ---- */

static DWORD npp_publish_blob(NppBlobObj *b, HBLOB *phBlob)
{
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        if (tt::try_hash_insert_probe(s.blobs)) {
            my_gen = ++s.next_blob_gen;
            b->gen = my_gen;
            s.blobs.insert(b);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete b; return NMERR_OUT_OF_MEMORY_; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phBlob), b)) {
        bool owned = false;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            auto it = s.blobs.find(b);
            if (it != s.blobs.end() && (*it)->gen == my_gen) {
                s.blobs.erase(it);
                owned = true;
            }
        }
        if (owned) delete b;
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_CreateBlob(HBLOB *phBlob)
{
    if (!phBlob || !tt::com_clear(phBlob)) return NMERR_INVALID_PARAMETER_;
    auto *b = new (std::nothrow) NppBlobObj();
    if (!b) return NMERR_OUT_OF_MEMORY_;
    return npp_publish_blob(b, phBlob);
}

static WINAPI DWORD tt_DestroyBlob(HBLOB hBlob)
{
    NppBlobObj *b = nullptr;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        s.blobs.erase(b);
    }
    delete b;
    return NMERR_SUCCESS_;
}

static void npp_copy_blob_contents(NppBlobObj *dst, const NppBlobObj *src, bool overwrite)
{
    for (const auto &okv : src->data) {
        for (const auto &ckv : okv.second) {
            for (const auto &tkv : ckv.second) {
                auto &dm = dst->data[okv.first][ckv.first];
                if (overwrite || dm.find(tkv.first) == dm.end()) dm[tkv.first] = tkv.second;
            }
        }
    }
    if (src->has_netinfo && (overwrite || !dst->has_netinfo)) { dst->has_netinfo = true; dst->netinfo = src->netinfo; }
    if (src->has_addr_filter && (overwrite || !dst->has_addr_filter)) { dst->has_addr_filter = true; dst->addr_filter = src->addr_filter; }
    if (src->has_etype_sap && (overwrite || !dst->has_etype_sap)) {
        dst->has_etype_sap = true; dst->sap_table = src->sap_table; dst->etype_table = src->etype_table; dst->etype_sap_flags = src->etype_sap_flags;
    }
    if (src->has_pattern_filter && (overwrite || !dst->has_pattern_filter)) { dst->has_pattern_filter = true; dst->pattern_expr = src->pattern_expr; }
    if (src->has_trigger && (overwrite || !dst->has_trigger)) { dst->has_trigger = true; dst->trigger = src->trigger; }
}

static WINAPI DWORD tt_DuplicateBlob(HBLOB hSrcBlob, HBLOB *phDstBlob)
{
    if (!tt::com_clear(phDstBlob)) return NMERR_INVALID_PARAMETER_;
    auto *dst = new (std::nothrow) NppBlobObj();
    if (!dst) return NMERR_OUT_OF_MEMORY_;
    uint64_t my_gen = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *src = nullptr;
        if (!npp_valid_blob_locked(s, hSrcBlob, &src)) {
            lk.unlock();
            delete dst;
            return NMERR_INVALID_BLOB_;
        }
        if (!tt::try_hash_insert_probe(s.blobs)) {
            lk.unlock();
            delete dst;
            return NMERR_OUT_OF_MEMORY_;
        }
        npp_copy_blob_contents(dst, src, true);
        my_gen = ++s.next_blob_gen;
        dst->gen = my_gen;
        s.blobs.insert(dst);
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phDstBlob), dst)) {
        bool owned = false;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            auto it = s.blobs.find(dst);
            if (it != s.blobs.end() && (*it)->gen == my_gen) {
                s.blobs.erase(it);
                owned = true;
            }
        }
        if (owned) delete dst;
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_LockBlob(HBLOB hBlob)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->lock_count++;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_UnlockBlob(HBLOB hBlob)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (b->lock_count == 0) return NMERR_NOT_LOCKED_;
    b->lock_count--;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_MergeBlob(HBLOB hDstBlob, HBLOB hSrcBlob)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *dst = nullptr, *src = nullptr;
    if (!npp_valid_blob_locked(s, hDstBlob, &dst) || !npp_valid_blob_locked(s, hSrcBlob, &src))
        return NMERR_INVALID_BLOB_;
    if (dst != src) npp_copy_blob_contents(dst, src, true);
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_RemoveFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName)
{
    if (!pOwnerName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag;
    if (!read_guest_astr(pOwnerName, &own)) return NMERR_INVALID_PARAMETER_;
    if (pCategoryName && !read_guest_astr(pCategoryName, &cat)) return NMERR_INVALID_PARAMETER_;
    if (pTagName && !read_guest_astr(pTagName, &tag)) return NMERR_INVALID_PARAMETER_;

    std::string own_l = ascii_lower(own);
    std::string cat_l = pCategoryName ? ascii_lower(cat) : std::string{};
    std::string tag_l = pTagName ? ascii_lower(tag) : std::string{};

    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    auto io = b->data.find(own_l);
    if (io == b->data.end()) return NMERR_BLOB_OWNER_NOT_FOUND_;
    if (!pCategoryName) {
        b->data.erase(io);
        return NMERR_SUCCESS_;
    }
    auto ic = io->second.find(cat_l);
    if (ic == io->second.end()) return NMERR_BLOB_CATEGORY_NOT_FOUND_;
    if (!pTagName) {
        io->second.erase(ic);
        if (io->second.empty()) b->data.erase(io);
        return NMERR_SUCCESS_;
    }
    auto it = ic->second.find(tag_l);
    if (it == ic->second.end()) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    ic->second.erase(it);
    if (ic->second.empty()) io->second.erase(ic);
    if (io->second.empty()) b->data.erase(io);
    return NMERR_SUCCESS_;
}

/* ---- Typed Blob Getters / Setters ---- */

static WINAPI DWORD tt_SetStringInBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, const char *pString)
{
    if (!pOwnerName || !pCategoryName || !pTagName || !pString) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) ||
        !read_guest_astr(pTagName, &tag) || !read_guest_astr(pString, &val))
        return NMERR_INVALID_PARAMETER_;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (!npp_set_str_locked(b, own, cat, tag, val)) return NMERR_OUT_OF_MEMORY_;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetStringFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, const char **ppString)
{
    if (!tt::com_clear((void **)ppString)) return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_get_str_locked(b, own, cat, tag, &val)) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    }
    char *gstr = (char *)tt_heap_alloc(val.size() + 1u, false);
    if (!gstr) return NMERR_OUT_OF_MEMORY_;
    if (!val.empty()) memcpy(gstr, val.data(), val.size());
    gstr[val.size()] = '\0';
    DWORD reg_err = NMERR_SUCCESS_;
    uint64_t reg_gen = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) reg_err = NMERR_INVALID_BLOB_;
        else if (!tt::try_vec_grow(b->guest_ptrs, b->guest_ptrs.size() + 1u)) reg_err = NMERR_OUT_OF_MEMORY_;
        else { b->guest_ptrs.push_back(gstr); reg_gen = b->gen; }
    }
    if (reg_err != NMERR_SUCCESS_) { tt_heap_free(gstr); return reg_err; }
    if (!tt::com_poke_ptr_ms((void **)ppString, gstr)) {
        bool owned = false;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            NppBlobObj *b = nullptr;
            if (npp_valid_blob_locked(s, hBlob, &b) && b->gen == reg_gen) {
                for (size_t i = b->guest_ptrs.size(); i-- > 0; ) {
                    if (b->guest_ptrs[i] == (void *)gstr) {
                        b->guest_ptrs.erase(b->guest_ptrs.begin() + (ptrdiff_t)i);
                        owned = true;
                        break;
                    }
                }
            }
        }
        if (owned) tt_heap_free(gstr);
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetStringsFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, WORD *pStringCount, const char ***ppStringArray)
{
    if (!pStringCount || !ppStringArray ||
        !tt_mem_writable(pStringCount, sizeof(*pStringCount)) ||
        !tt_mem_writable(ppStringArray, sizeof(*ppStringArray))) return NMERR_INVALID_PARAMETER_;
    if (!p3c_poke_u16(pStringCount, 0u) || !tt::com_clear(ppStringArray))
        return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    std::string own_l = ascii_lower(own), cat_l = ascii_lower(cat), tag_l = ascii_lower(tag);
    std::vector<std::string> vals;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        auto io = b->data.find(own_l);
        if (io == b->data.end()) return NMERR_BLOB_OWNER_NOT_FOUND_;
        auto ic = io->second.find(cat_l);
        if (ic == io->second.end()) return NMERR_BLOB_CATEGORY_NOT_FOUND_;
        auto it = ic->second.find(tag_l);
        if (it == ic->second.end() || it->second.values.empty()) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        const auto &src = it->second.values;
        if (!tt::try_vec_grow(vals, src.size())) return NMERR_OUT_OF_MEMORY_;
        for (const auto &sv : src) {
            std::string cp;
            if (!tt::try_str_reserve(cp, sv.size())) return NMERR_OUT_OF_MEMORY_;
            cp = sv;
            vals.push_back(std::move(cp));
        }
    }
    size_t arr_bytes = 0;
    if (!tt::checked_mul(vals.size(), sizeof(const char *), &arr_bytes)) return NMERR_OUT_OF_MEMORY_;
    auto **arr = (const char **)tt_heap_alloc(arr_bytes ? arr_bytes : sizeof(const char *), true);
    if (!arr) return NMERR_OUT_OF_MEMORY_;
    std::vector<void *> owned;
    if (!tt::try_vec_grow(owned, vals.size() + 1u)) { tt_heap_free(arr); return NMERR_OUT_OF_MEMORY_; }
    owned.push_back(arr);
    for (size_t i = 0; i < vals.size(); i++) {
        char *gs = (char *)tt_heap_alloc(vals[i].size() + 1u, false);
        if (!gs) {
            for (void *p : owned) tt_heap_free(p);
            return NMERR_OUT_OF_MEMORY_;
        }
        if (!vals[i].empty()) memcpy(gs, vals[i].data(), vals[i].size());
        gs[vals[i].size()] = '\0';
        arr[i] = gs;
        owned.push_back(gs);
    }
    DWORD reg_err = NMERR_SUCCESS_;
    uint64_t reg_gen = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        size_t need = 0;
        if (!npp_valid_blob_locked(s, hBlob, &b)) reg_err = NMERR_INVALID_BLOB_;
        else if (!tt::checked_add(b->guest_ptrs.size(), owned.size(), &need) || !tt::try_vec_grow(b->guest_ptrs, need))
            reg_err = NMERR_OUT_OF_MEMORY_;
        else {
            for (void *p : owned) b->guest_ptrs.push_back(p);
            reg_gen = b->gen;
        }
    }
    if (reg_err != NMERR_SUCCESS_) {
        for (void *p : owned) tt_heap_free(p);
        return reg_err;
    }
    WORD cnt = (WORD)vals.size();
    if (!p3c_poke_u16(pStringCount, cnt) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppStringArray), arr)) {
        (void)p3c_poke_u16(pStringCount, 0u);
        size_t keep = 0;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            NppBlobObj *b = nullptr;
            if (npp_valid_blob_locked(s, hBlob, &b) && b->gen == reg_gen) {
                for (size_t j = 0; j < owned.size(); j++) {
                    void *p = owned[j];
                    for (size_t i = b->guest_ptrs.size(); i-- > 0; ) {
                        if (b->guest_ptrs[i] == p) {
                            b->guest_ptrs.erase(b->guest_ptrs.begin() + (ptrdiff_t)i);
                            owned[keep++] = p;
                            break;
                        }
                    }
                }
            }
        }
        for (size_t k = 0; k < keep; k++) tt_heap_free(owned[k]);
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_SetBoolInBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, BOOL fBool)
{
    return tt_SetStringInBlob(hBlob, pOwnerName, pCategoryName, pTagName, fBool ? "TRUE" : "FALSE");
}

static WINAPI DWORD tt_GetBoolFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, BOOL *pfBool)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfBool), 0u)) return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_get_str_locked(b, own, cat, tag, &val)) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    }
    std::string lv = ascii_lower(val);
    if (lv == "true" || lv == "1" || lv == "yes")
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfBool), 1u) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    if (lv == "false" || lv == "0" || lv == "no")
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfBool), 0u) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    return NMERR_BLOB_CONVERSION_ERROR_;
}

static WINAPI DWORD tt_SetDwordInBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, DWORD dwVal)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", (unsigned)dwVal);
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (!npp_set_str_locked(b, own, cat, tag, buf)) return NMERR_OUT_OF_MEMORY_;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetDwordFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, DWORD *pdwVal)
{
    if (!tt::com_poke_u32_ms(pdwVal, 0u)) return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_get_str_locked(b, own, cat, tag, &val)) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    }
    char *end = nullptr;
    unsigned long v = strtoul(val.c_str(), &end, 0);
    if (!end || end == val.c_str() || *end != '\0') return NMERR_BLOB_CONVERSION_ERROR_;
    return tt::com_poke_u32_ms(pdwVal, (DWORD)v) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
}

static WINAPI DWORD tt_SetMacAddressInBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, const BYTE *pMac)
{
    if (!pOwnerName || !pCategoryName || !pTagName || !pMac || !tt_mem_readable(pMac, 6)) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    BYTE mac[6];
    memcpy(mac, pMac, 6);
    char buf[16];
    snprintf(buf, sizeof(buf), "%02X%02X%02X%02X%02X%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (!npp_set_str_locked(b, own, cat, tag, buf)) return NMERR_OUT_OF_MEMORY_;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetMacAddressFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, BYTE *pMac)
{
    if (!pMac || !tt_poke_zero(pMac, 6)) return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_get_str_locked(b, own, cat, tag, &val)) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    }
    std::string hex;
    for (char c : val) if (isxdigit((unsigned char)c)) hex.push_back(c);
    if (hex.size() != 12) return NMERR_BLOB_CONVERSION_ERROR_;
    BYTE out[6];
    for (int i = 0; i < 6; i++) {
        char pair[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        out[i] = (BYTE)strtoul(pair, nullptr, 16);
    }
    return tt_poke_copy(pMac, out, 6) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
}

static WINAPI DWORD tt_SetClassIDInBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, const GUID *pClsID)
{
    if (!pOwnerName || !pCategoryName || !pTagName || !pClsID || !tt_mem_readable(pClsID, sizeof(GUID)))
        return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    GUID g;
    memcpy(&g, pClsID, sizeof(g));
    char buf[48];
    tt_guid_format_a(g, buf, sizeof buf, true, true);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (!npp_set_str_locked(b, own, cat, tag, buf)) return NMERR_OUT_OF_MEMORY_;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetClassIDFromBlob(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pTagName, GUID *pClsID)
{
    if (!pClsID || !tt_poke_zero(pClsID, sizeof(GUID))) return NMERR_INVALID_PARAMETER_;
    if (!pOwnerName || !pCategoryName || !pTagName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, tag, val;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat) || !read_guest_astr(pTagName, &tag))
        return NMERR_INVALID_PARAMETER_;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_get_str_locked(b, own, cat, tag, &val)) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    }
    GUID g;
    if (!tt_guid_parse_a(val.data(), val.size(), &g, TT_GUID_BRACES_OPT))
        return NMERR_BLOB_CONVERSION_ERROR_;
    return tt_poke_copy(pClsID, &g, sizeof(g)) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
}

/* ---- NetworkInfo, MacType, Filters, Trigger ---- */

static WINAPI DWORD tt_SetNetworkInfoInBlob(HBLOB hBlob, const NppNetworkInfo *pNetInfo)
{
    if (!pNetInfo || !tt_mem_readable(pNetInfo, sizeof(*pNetInfo))) return NMERR_INVALID_PARAMETER_;
    NppNetworkInfo ni;
    memcpy(&ni, pNetInfo, sizeof(ni));
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->has_netinfo = true;
    b->netinfo = ni;
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", (unsigned)ni.MacType);
    if (!npp_set_str_locked(b, "NPP", "NetworkInfo", "MacType", buf)) return NMERR_OUT_OF_MEMORY_;
    snprintf(buf, sizeof(buf), "%u", (unsigned)ni.LinkSpeed);
    if (!npp_set_str_locked(b, "NPP", "NetworkInfo", "LinkSpeed", buf)) return NMERR_OUT_OF_MEMORY_;
    snprintf(buf, sizeof(buf), "%u", (unsigned)ni.Flags);
    if (!npp_set_str_locked(b, "NPP", "NetworkInfo", "Flags", buf)) return NMERR_OUT_OF_MEMORY_;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNetworkInfoFromBlob(HBLOB hBlob, NppNetworkInfo *pNetInfo)
{
    if (!pNetInfo || !tt_mem_writable(pNetInfo, sizeof(*pNetInfo))) return NMERR_INVALID_PARAMETER_;
    NppNetworkInfo ni{};
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!b->has_netinfo) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        ni = b->netinfo;
    }
    return tt_poke_copy(pNetInfo, &ni, sizeof(ni)) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
}

static WINAPI DWORD tt_GetNPPMacTypeAsNumber(HBLOB hBlob, DWORD *pMacType)
{
    if (!tt::com_poke_u32_ms(pMacType, 0u)) return NMERR_INVALID_PARAMETER_;
    std::string val;
    bool has_ni = false;
    DWORD ni_mac = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (b->has_netinfo) { has_ni = true; ni_mac = b->netinfo.MacType; }
        else if (!npp_get_str_locked(b, "NPP", "NetworkInfo", "MacType", &val) &&
                 !npp_get_str_locked(b, "NPP", "Config", "MacType", &val)) {
            return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        }
    }
    if (has_ni) return tt::com_poke_u32_ms(pMacType, ni_mac) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    std::string lv = ascii_lower(val);
    if (lv == "ethernet")  return tt::com_poke_u32_ms(pMacType, MAC_TYPE_ETHERNET_) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    if (lv == "tokenring") return tt::com_poke_u32_ms(pMacType, MAC_TYPE_TOKENRING_) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    if (lv == "fddi")      return tt::com_poke_u32_ms(pMacType, MAC_TYPE_FDDI_) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    if (lv == "atm")       return tt::com_poke_u32_ms(pMacType, MAC_TYPE_ATM_) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
    char *end = nullptr;
    unsigned long n = strtoul(val.c_str(), &end, 0);
    if (!end || end == val.c_str() || *end != '\0') return NMERR_BLOB_CONVERSION_ERROR_;
    return tt::com_poke_u32_ms(pMacType, (DWORD)n) ? NMERR_SUCCESS_ : NMERR_INVALID_PARAMETER_;
}

static WINAPI DWORD tt_SetNPPAddressFilterInBlob(HBLOB hBlob, const NppAddressTable *pAddressTable)
{
    if (!pAddressTable || !tt_mem_readable(pAddressTable, sizeof(*pAddressTable))) return NMERR_INVALID_PARAMETER_;
    NppAddressTable tbl;
    memcpy(&tbl, pAddressTable, sizeof(tbl));
    if (tbl.nAddressPairs > 8u) return NMERR_INVALID_PARAMETER_;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->has_addr_filter = true;
    b->addr_filter = tbl;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNPPAddressFilterFromBlob(HBLOB hBlob, NppAddressTable *pAddressTable, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (!pAddressTable || !tt_mem_writable(pAddressTable, sizeof(*pAddressTable))) return NMERR_INVALID_PARAMETER_;
    NppAddressTable tbl;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!b->has_addr_filter) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        tbl = b->addr_filter;
    }
    return tt_poke_copy(pAddressTable, &tbl, sizeof(tbl)) ? NMERR_SUCCESS_ : NMERR_BUFFER_TOO_SMALL_;
}

static WINAPI DWORD tt_SetNPPEtypeSapFilter(HBLOB hBlob, WORD nSaps, WORD nEtypes, const BYTE *lpSapTable, const WORD *lpEtypeTable, DWORD FilterFlags, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (nSaps > 0 && (!lpSapTable || !tt_mem_readable(lpSapTable, nSaps))) return NMERR_INVALID_PARAMETER_;
    size_t et_bytes = (size_t)nEtypes * sizeof(WORD);
    if (nEtypes > 0 && (!lpEtypeTable || !tt_mem_readable(lpEtypeTable, et_bytes))) return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> saps;
    std::vector<uint16_t> etypes;
    if (nSaps) {
        if (!tt::try_vec_grow(saps, nSaps)) return NMERR_OUT_OF_MEMORY_;
        saps.resize(nSaps);
        memcpy(saps.data(), lpSapTable, nSaps);
    }
    if (nEtypes) {
        if (!tt::try_vec_grow(etypes, nEtypes)) return NMERR_OUT_OF_MEMORY_;
        etypes.resize(nEtypes);
        memcpy(etypes.data(), lpEtypeTable, et_bytes);
    }
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->has_etype_sap = true;
    b->sap_table = std::move(saps);
    b->etype_table = std::move(etypes);
    b->etype_sap_flags = FilterFlags;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNPPEtypeSapFilter(HBLOB hBlob, WORD *pnSaps, WORD *pnEtypes, BYTE **lppSapTable, WORD **lppEtypeTable, DWORD *pFilterFlags, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (!pnSaps || !pnEtypes || !lppSapTable || !lppEtypeTable || !pFilterFlags ||
        !tt_mem_writable(pnSaps, sizeof(*pnSaps)) || !tt_mem_writable(pnEtypes, sizeof(*pnEtypes)) ||
        !tt_mem_writable(lppSapTable, sizeof(*lppSapTable)) || !tt_mem_writable(lppEtypeTable, sizeof(*lppEtypeTable)) ||
        !tt_mem_writable(pFilterFlags, sizeof(*pFilterFlags)))
        return NMERR_INVALID_PARAMETER_;
    if (!p3c_poke_u16(pnSaps, 0u) || !p3c_poke_u16(pnEtypes, 0u) ||
        !tt::com_clear(lppSapTable) || !tt::com_clear(lppEtypeTable) ||
        !tt::com_poke_u32_ms(pFilterFlags, 0u))
        return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> saps;
    std::vector<uint16_t> etypes;
    DWORD flags = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!b->has_etype_sap) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        saps = b->sap_table;
        etypes = b->etype_table;
        flags = b->etype_sap_flags;
    }
    BYTE *gs = nullptr;
    WORD *ge = nullptr;
    if (!saps.empty()) {
        gs = (BYTE *)tt_heap_alloc(saps.size(), false);
        if (!gs) return NMERR_OUT_OF_MEMORY_;
        memcpy(gs, saps.data(), saps.size());
    }
    if (!etypes.empty()) {
        ge = (WORD *)tt_heap_alloc(etypes.size() * sizeof(WORD), false);
        if (!ge) { if (gs) tt_heap_free(gs); return NMERR_OUT_OF_MEMORY_; }
        memcpy(ge, etypes.data(), etypes.size() * sizeof(WORD));
    }
    WORD ns = (WORD)saps.size(), ne = (WORD)etypes.size();
    if (!p3c_poke_u16(pnSaps, ns) ||
        !p3c_poke_u16(pnEtypes, ne) ||
        !tt::com_poke_u32_ms(pFilterFlags, flags) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(lppSapTable), gs) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(lppEtypeTable), ge)) {
        (void)p3c_poke_u16(pnSaps, 0u);
        (void)p3c_poke_u16(pnEtypes, 0u);
        (void)tt::com_poke_u32_ms(pFilterFlags, 0u);
        (void)tt::com_clear(lppSapTable);
        (void)tt::com_clear(lppEtypeTable);
        if (gs) tt_heap_free(gs);
        if (ge) tt_heap_free(ge);
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

/* EXPRESSION starts with DWORD nAndExps (<= 4), each ANDEXP has DWORD nPatternMatches (<= 4) + 4*NppPatternMatch */
static constexpr size_t kNppExprFixedSize = sizeof(DWORD) + 4u * (sizeof(DWORD) + 4u * sizeof(NppPatternMatch));

static WINAPI DWORD tt_SetNPPPatternFilterInBlob(HBLOB hBlob, const void *pExpression, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (!pExpression || !tt_mem_readable(pExpression, sizeof(DWORD))) return NMERR_INVALID_PARAMETER_;
    DWORD n_and = 0;
    memcpy(&n_and, pExpression, sizeof(n_and));
    if (n_and > 4u) return NMERR_INVALID_PARAMETER_;
    size_t copy_sz = tt_mem_readable(pExpression, kNppExprFixedSize) ? kNppExprFixedSize : sizeof(DWORD);
    std::vector<uint8_t> expr(copy_sz);
    memcpy(expr.data(), pExpression, copy_sz);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->has_pattern_filter = true;
    b->pattern_expr = std::move(expr);
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNPPPatternFilterFromBlob(HBLOB hBlob, void *pExpression, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (!pExpression || !tt_mem_writable(pExpression, sizeof(DWORD))) return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> expr;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!b->has_pattern_filter || b->pattern_expr.empty()) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        expr = b->pattern_expr;
    }
    if (!tt_mem_writable(pExpression, expr.size())) return NMERR_BUFFER_TOO_SMALL_;
    return tt_poke_copy(pExpression, expr.data(), expr.size()) ? NMERR_SUCCESS_ : NMERR_BUFFER_TOO_SMALL_;
}

static WINAPI DWORD tt_SetNPPTriggerInBlob(HBLOB hBlob, const NppTrigger *pTrigger)
{
    if (!pTrigger || !tt_mem_readable(pTrigger, sizeof(*pTrigger))) return NMERR_INVALID_PARAMETER_;
    NppTrigger tr;
    memcpy(&tr, pTrigger, sizeof(tr));
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    b->has_trigger = true;
    b->trigger = tr;
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNPPTriggerFromBlob(HBLOB hBlob, NppTrigger *pTrigger, HBLOB hErrorBlob)
{
    (void)hErrorBlob;
    if (!pTrigger || !tt_mem_writable(pTrigger, sizeof(*pTrigger))) return NMERR_INVALID_PARAMETER_;
    NppTrigger tr;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!b->has_trigger) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
        tr = b->trigger;
    }
    return tt_poke_copy(pTrigger, &tr, sizeof(tr)) ? NMERR_SUCCESS_ : NMERR_BUFFER_TOO_SMALL_;
}

/* ---- Marshaling, File I/O, Registry I/O ---- */

static constexpr uint32_t kNppWireMagic = 0x4250504Eu; /* 'NPPB' */

static bool wire_put_bytes(std::vector<uint8_t> &v, const void *p, size_t n) noexcept
{
    if (!n) return true;
    size_t need = 0;
    if (__builtin_add_overflow(v.size(), n, &need) || !tt::try_vec_grow(v, need)) return false;
    const uint8_t *bp = static_cast<const uint8_t *>(p);
    v.insert(v.end(), bp, bp + n);
    return true;
}
static bool wire_put_u32(std::vector<uint8_t> &v, uint32_t x) noexcept
{
    uint8_t b[4]; memcpy(b, &x, 4); return wire_put_bytes(v, b, 4);
}
static bool wire_put_str(std::vector<uint8_t> &v, const std::string &s) noexcept
{
    return wire_put_u32(v, (uint32_t)s.size()) && wire_put_bytes(v, s.data(), s.size());
}
static bool wire_get_u32(const uint8_t *buf, size_t len, size_t &off, uint32_t *out)
{
    if (off + 4 > len) return false;
    memcpy(out, buf + off, 4);
    off += 4;
    return true;
}
static bool wire_get_str(const uint8_t *buf, size_t len, size_t &off, std::string *out)
{
    uint32_t n = 0;
    if (!wire_get_u32(buf, len, off, &n) || (size_t)n > len - off) return false;
    if ((size_t)n > out->max_size()) return false;
    if ((size_t)n > out->capacity()) {
        std::string().swap(*out);
        size_t probe = 0;
        if (!tt::checked_add((size_t)n, (size_t)65u, &probe) || !tt::try_alloc_probe(probe)) return false;
    }
    out->assign((const char *)buf + off, n);
    off += n;
    return true;
}

static bool npp_serialize_blob_locked(const NppBlobObj *b, std::vector<uint8_t> *out)
{
    std::vector<uint8_t> body;
    uint32_t entry_count = 0;
    for (const auto &okv : b->data)
        for (const auto &ckv : okv.second)
            entry_count += (uint32_t)ckv.second.size();
    if (!wire_put_u32(body, entry_count)) return false;
    for (const auto &okv : b->data) {
        for (const auto &ckv : okv.second) {
            for (const auto &tkv : ckv.second) {
                if (!wire_put_str(body, tkv.second.owner) ||
                    !wire_put_str(body, tkv.second.category) ||
                    !wire_put_str(body, tkv.second.tag) ||
                    !wire_put_u32(body, (uint32_t)tkv.second.values.size()))
                    return false;
                for (const auto &val : tkv.second.values)
                    if (!wire_put_str(body, val)) return false;
            }
        }
    }
    uint32_t flags = (b->has_netinfo ? 1u : 0u) | (b->has_addr_filter ? 2u : 0u) |
                     (b->has_etype_sap ? 4u : 0u) | (b->has_pattern_filter ? 8u : 0u) |
                     (b->has_trigger ? 16u : 0u);
    if (!wire_put_u32(body, flags)) return false;
    if (b->has_netinfo && !wire_put_bytes(body, &b->netinfo, sizeof(b->netinfo))) return false;
    if (b->has_addr_filter && !wire_put_bytes(body, &b->addr_filter, sizeof(b->addr_filter))) return false;
    if (b->has_etype_sap) {
        size_t et_bytes = 0;
        if (!wire_put_u32(body, b->etype_sap_flags) ||
            !wire_put_u32(body, (uint32_t)b->sap_table.size()) ||
            !wire_put_bytes(body, b->sap_table.data(), b->sap_table.size()) ||
            !wire_put_u32(body, (uint32_t)b->etype_table.size()) ||
            __builtin_mul_overflow(b->etype_table.size(), sizeof(uint16_t), &et_bytes) ||
            !wire_put_bytes(body, b->etype_table.data(), et_bytes))
            return false;
    }
    if (b->has_pattern_filter) {
        if (!wire_put_u32(body, (uint32_t)b->pattern_expr.size()) ||
            !wire_put_bytes(body, b->pattern_expr.data(), b->pattern_expr.size()))
            return false;
    }
    if (b->has_trigger && !wire_put_bytes(body, &b->trigger, sizeof(b->trigger))) return false;
    if (body.size() > UINT32_MAX - 16u) return false;
    out->clear();
    if (!tt::try_vec_grow(*out, body.size() + 16u) ||
        !wire_put_u32(*out, kNppWireMagic) ||
        !wire_put_u32(*out, 1u) ||
        !wire_put_u32(*out, (uint32_t)body.size()) ||
        !wire_put_u32(*out, body.empty() ? 0u : tt_crc32(body.data(), body.size())) ||
        !wire_put_bytes(*out, body.data(), body.size()))
        return false;
    return true;
}

static bool npp_deserialize_blob(const uint8_t *buf, size_t len, NppBlobObj *dst)
{
    if (!buf || len < 16u) return false;
    size_t off = 0;
    uint32_t magic = 0, ver = 0, body_sz = 0, crc = 0;
    if (!wire_get_u32(buf, len, off, &magic) || magic != kNppWireMagic) return false;
    if (!wire_get_u32(buf, len, off, &ver) || ver != 1u) return false;
    if (!wire_get_u32(buf, len, off, &body_sz) || (size_t)body_sz != len - 16u) return false;
    if (!wire_get_u32(buf, len, off, &crc)) return false;
    uint32_t actual = body_sz ? tt_crc32(buf + 16u, body_sz) : 0u;
    if (actual != crc) return false;

    uint32_t entry_count = 0;
    if (!wire_get_u32(buf, len, off, &entry_count)) return false;
    for (uint32_t i = 0; i < entry_count; i++) {
        std::string own, cat, tag;
        uint32_t vc = 0;
        if (!wire_get_str(buf, len, off, &own) || !wire_get_str(buf, len, off, &cat) ||
            !wire_get_str(buf, len, off, &tag) || !wire_get_u32(buf, len, off, &vc))
            return false;
        auto &e = dst->data[ascii_lower(own)][ascii_lower(cat)][ascii_lower(tag)];
        e.owner = own; e.category = cat; e.tag = tag;
        e.values.clear();
        for (uint32_t j = 0; j < vc; j++) {
            std::string v;
            if (!wire_get_str(buf, len, off, &v)) return false;
            e.values.push_back(std::move(v));
        }
    }
    uint32_t flags = 0;
    if (!wire_get_u32(buf, len, off, &flags)) return false;
    if (flags & 1u) {
        if (sizeof(dst->netinfo) > len - off) return false;
        memcpy(&dst->netinfo, buf + off, sizeof(dst->netinfo));
        off += sizeof(dst->netinfo);
        dst->has_netinfo = true;
    }
    if (flags & 2u) {
        if (sizeof(dst->addr_filter) > len - off) return false;
        memcpy(&dst->addr_filter, buf + off, sizeof(dst->addr_filter));
        off += sizeof(dst->addr_filter);
        dst->has_addr_filter = true;
    }
    if (flags & 4u) {
        uint32_t fl = 0, ns = 0, ne = 0;
        if (!wire_get_u32(buf, len, off, &fl) || !wire_get_u32(buf, len, off, &ns) || (size_t)ns > len - off)
            return false;
        if ((size_t)ns > dst->sap_table.max_size()) return false;
        if ((size_t)ns > dst->sap_table.capacity()) {
            std::vector<uint8_t>().swap(dst->sap_table);
            if (!tt::try_alloc_probe(ns)) return false;
        }
        dst->sap_table.assign(buf + off, buf + off + ns);
        off += ns;
        size_t eb = 0;
        if (!wire_get_u32(buf, len, off, &ne) || !tt::checked_mul((size_t)ne, sizeof(uint16_t), &eb) || eb > len - off)
            return false;
        if ((size_t)ne > dst->etype_table.max_size()) return false;
        if ((size_t)ne > dst->etype_table.capacity()) {
            std::vector<uint16_t>().swap(dst->etype_table);
            if (!tt::try_alloc_probe(eb)) return false;
        }
        dst->etype_table.resize(ne);
        if (eb) memcpy(dst->etype_table.data(), buf + off, eb);
        off += eb;
        dst->etype_sap_flags = fl;
        dst->has_etype_sap = true;
    }
    if (flags & 8u) {
        uint32_t ps = 0;
        if (!wire_get_u32(buf, len, off, &ps) || (size_t)ps > len - off) return false;
        if ((size_t)ps > dst->pattern_expr.max_size()) return false;
        if ((size_t)ps > dst->pattern_expr.capacity()) {
            std::vector<uint8_t>().swap(dst->pattern_expr);
            if (!tt::try_alloc_probe(ps)) return false;
        }
        dst->pattern_expr.assign(buf + off, buf + off + ps);
        off += ps;
        dst->has_pattern_filter = true;
    }
    if (flags & 16u) {
        if (sizeof(dst->trigger) > len - off) return false;
        memcpy(&dst->trigger, buf + off, sizeof(dst->trigger));
        off += sizeof(dst->trigger);
        dst->has_trigger = true;
    }
    return true;
}

static WINAPI DWORD tt_MarshalBlob(HBLOB hBlob, DWORD *pSize, BYTE **ppBuffer)
{
    if (!pSize || !ppBuffer || !tt_mem_writable(pSize, sizeof(*pSize)) || !tt_mem_writable(ppBuffer, sizeof(*ppBuffer)))
        return NMERR_INVALID_PARAMETER_;
    if (!tt::com_poke_u32_ms(pSize, 0u) || !tt::com_clear(ppBuffer))
        return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> wire;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_serialize_blob_locked(b, &wire)) return NMERR_OUT_OF_MEMORY_;
    }
    BYTE *gbuf = (BYTE *)tt_heap_alloc(wire.size(), false);
    if (!gbuf) return NMERR_OUT_OF_MEMORY_;
    memcpy(gbuf, wire.data(), wire.size());
    DWORD sz = (DWORD)wire.size();
    if (!tt::com_poke_u32_ms(pSize, sz)) { tt_heap_free(gbuf); return NMERR_INVALID_PARAMETER_; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppBuffer), gbuf)) {
        (void)tt::com_poke_u32_ms(pSize, 0u);
        tt_heap_free(gbuf);
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_UnMarshalBlob(HBLOB *phBlob, DWORD dwSize, const BYTE *pBuffer)
{
    if (!phBlob || !tt::com_clear(phBlob)) return NMERR_INVALID_PARAMETER_;
    if (!pBuffer || dwSize < 16u)
        return NMERR_INVALID_PARAMETER_;
    std::unique_ptr<uint8_t[]> copy(new (std::nothrow) uint8_t[dwSize]);
    if (!copy) return NMERR_OUT_OF_MEMORY_;
    if (!tt_peek_copy(copy.get(), pBuffer, dwSize)) return NMERR_INVALID_PARAMETER_;
    auto *b = new (std::nothrow) NppBlobObj();
    if (!b) return NMERR_OUT_OF_MEMORY_;
    if (!npp_deserialize_blob(copy.get(), dwSize, b)) {
        delete b;
        return NMERR_INVALID_BLOB_;
    }
    return npp_publish_blob(b, phBlob);
}

static WINAPI DWORD tt_WriteBlobToFile(HBLOB hBlob, const char *pFileName)
{
    if (!pFileName) return NMERR_INVALID_PARAMETER_;
    std::string fname;
    if (!read_guest_astr(pFileName, &fname) || fname.empty()) return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> wire;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_serialize_blob_locked(b, &wire)) return NMERR_OUT_OF_MEMORY_;
    }
    DWORD e = tt_save_file(tt::AU(fname.c_str()), wire.data(), wire.size());
    return !e ? NMERR_SUCCESS_ : e == 112 /* ERROR_DISK_FULL */ ? NMERR_OUT_OF_MEMORY_ : NMERR_FILE_NOT_FOUND_;   /* (inferred) */
}

static WINAPI DWORD tt_ReadBlobFromFile(HBLOB *phBlob, const char *pFileName)
{
    if (!phBlob || !tt::com_clear(phBlob)) return NMERR_INVALID_PARAMETER_;
    if (!pFileName) return NMERR_INVALID_PARAMETER_;
    std::string fname;
    if (!read_guest_astr(pFileName, &fname) || fname.empty()) return NMERR_INVALID_PARAMETER_;
    char *upath = tt_win_to_unix(tt::AU(fname.c_str()));
    if (!upath) return NMERR_FILE_NOT_FOUND_;
    int fd = tt_open_regular_ro(upath);
    int err = errno;
    free(upath);
    if (fd < 0) {
        if (err == ENOENT || err == ENOTDIR || err == EACCES) return NMERR_FILE_NOT_FOUND_;
        return NMERR_INVALID_BLOB_;
    }
    tt::TryBuf wire;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t n = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (n < 0) { close(fd); return NMERR_INVALID_BLOB_; }
        if (n == 0) break;
        if (!wire.append(chunk, (size_t)n)) { close(fd); return NMERR_OUT_OF_MEMORY_; }
    }
    close(fd);
    auto *b = new (std::nothrow) NppBlobObj();
    if (!b) return NMERR_OUT_OF_MEMORY_;
    if (!npp_deserialize_blob(reinterpret_cast<const uint8_t *>(wire.data()), wire.size(), b)) {
        delete b;
        return NMERR_INVALID_BLOB_;
    }
    return npp_publish_blob(b, phBlob);
}

static WINAPI DWORD tt_WriteCrackedBlobToFile(HBLOB hBlob, const char *pFileName)
{
    if (!pFileName) return NMERR_INVALID_PARAMETER_;
    std::string fname;
    if (!read_guest_astr(pFileName, &fname) || fname.empty()) return NMERR_INVALID_PARAMETER_;
    std::string text;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        size_t need = 0;
        for (const auto &okv : b->data) {
            bool wrote_owner = false;
            for (const auto &ckv : okv.second) {
                bool wrote_cat = false;
                for (const auto &tkv : ckv.second) {
                    if (!wrote_owner) {
                        if (__builtin_add_overflow(need, tkv.second.owner.size(), &need) ||
                            __builtin_add_overflow(need, (size_t)3u, &need))
                            return NMERR_OUT_OF_MEMORY_;
                        wrote_owner = true;
                    }
                    if (!wrote_cat) {
                        if (__builtin_add_overflow(need, tkv.second.category.size(), &need) ||
                            __builtin_add_overflow(need, (size_t)5u, &need))
                            return NMERR_OUT_OF_MEMORY_;
                        wrote_cat = true;
                    }
                    for (const auto &v : tkv.second.values) {
                        if (__builtin_add_overflow(need, tkv.second.tag.size(), &need) ||
                            __builtin_add_overflow(need, v.size(), &need) ||
                            __builtin_add_overflow(need, (size_t)8u, &need))
                            return NMERR_OUT_OF_MEMORY_;
                    }
                }
            }
        }
        if (need > 0 && !tt::try_str_reserve(text, need)) return NMERR_OUT_OF_MEMORY_;
        for (const auto &okv : b->data) {
            bool wrote_owner = false;
            for (const auto &ckv : okv.second) {
                bool wrote_cat = false;
                for (const auto &tkv : ckv.second) {
                    if (!wrote_owner) {
                        text.push_back('['); text.append(tkv.second.owner); text.append("]\n");
                        wrote_owner = true;
                    }
                    if (!wrote_cat) {
                        text.append("  ["); text.append(tkv.second.category); text.append("]\n");
                        wrote_cat = true;
                    }
                    for (const auto &v : tkv.second.values) {
                        text.append("    "); text.append(tkv.second.tag); text.append(" = ");
                        text.append(v); text.push_back('\n');
                    }
                }
            }
        }
    }
    DWORD e = tt_save_file(tt::AU(fname.c_str()), text.data(), text.size());
    return !e ? NMERR_SUCCESS_ : e == 112 /* ERROR_DISK_FULL */ ? NMERR_OUT_OF_MEMORY_ : NMERR_FILE_NOT_FOUND_;   /* (inferred) */
}

/* Registry thunk helpers (all via WINAPI tt_cached_builtin -> zero XMM spills) */
typedef LONG (WINAPI *pfn_RegCreateKeyExA)(HKEY, const char *, DWORD, char *, DWORD, DWORD, void *, HKEY *, DWORD *);
typedef LONG (WINAPI *pfn_RegOpenKeyExA)(HKEY, const char *, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *pfn_RegSetValueExA)(HKEY, const char *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *pfn_RegQueryValueExA)(HKEY, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *pfn_RegDeleteKeyA)(HKEY, const char *);
typedef LONG (WINAPI *pfn_RegCloseKey)(HKEY);

static WINAPI DWORD tt_RegCreateBlobKey(HKEY hKey, const char *szBlobName, HBLOB hBlob)
{
    if (!hKey || !szBlobName) return NMERR_INVALID_PARAMETER_;
    std::string sub;
    if (!read_guest_astr(szBlobName, &sub) || sub.empty()) return NMERR_INVALID_PARAMETER_;
    std::vector<uint8_t> wire;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        NppBlobObj *b = nullptr;
        if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
        if (!npp_serialize_blob_locked(b, &wire)) return NMERR_OUT_OF_MEMORY_;
    }
    static void *s_create = nullptr, *s_set = nullptr, *s_close = nullptr;
    auto fn_create = (pfn_RegCreateKeyExA)tt_cached_builtin(&s_create, "advapi32", "RegCreateKeyExA");
    auto fn_set    = (pfn_RegSetValueExA)tt_cached_builtin(&s_set, "advapi32", "RegSetValueExA");
    auto fn_close  = (pfn_RegCloseKey)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!fn_create || !fn_set || !fn_close) return NMERR_OUT_OF_MEMORY_;
    HKEY hSub = nullptr;
    LONG rc = fn_create(hKey, sub.c_str(), 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, &hSub, nullptr);
    if (rc != 0) return NMERR_INVALID_PARAMETER_;
    rc = fn_set(hSub, "Blob", 0, 3u /* REG_BINARY */, wire.data(), (DWORD)wire.size());
    fn_close(hSub);
    return (rc == 0) ? NMERR_SUCCESS_ : NMERR_OUT_OF_MEMORY_;
}

static WINAPI DWORD tt_RegOpenBlobKey(HKEY hKey, const char *szBlobName, HBLOB *phBlob)
{
    if (!tt::com_clear(phBlob)) return NMERR_INVALID_PARAMETER_;
    if (!hKey || !szBlobName) return NMERR_INVALID_PARAMETER_;
    std::string sub;
    if (!read_guest_astr(szBlobName, &sub) || sub.empty()) return NMERR_INVALID_PARAMETER_;
    static void *s_open = nullptr, *s_query = nullptr, *s_close = nullptr;
    auto fn_open  = (pfn_RegOpenKeyExA)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExA");
    auto fn_query = (pfn_RegQueryValueExA)tt_cached_builtin(&s_query, "advapi32", "RegQueryValueExA");
    auto fn_close = (pfn_RegCloseKey)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!fn_open || !fn_query || !fn_close) return NMERR_OUT_OF_MEMORY_;
    HKEY hSub = nullptr;
    if (fn_open(hKey, sub.c_str(), 0, 0x20019u /* KEY_READ */, &hSub) != 0) return NMERR_BLOB_ENTRY_DOES_NOT_EXIST_;
    DWORD type = 0, sz = 0;
    LONG rc = fn_query(hSub, "Blob", nullptr, &type, nullptr, &sz);
    if (rc != 0 || sz < 16u) { fn_close(hSub); return NMERR_INVALID_BLOB_; }
    std::unique_ptr<uint8_t[]> wire(new (std::nothrow) uint8_t[sz]);
    if (!wire) { fn_close(hSub); return NMERR_OUT_OF_MEMORY_; }
    rc = fn_query(hSub, "Blob", nullptr, &type, wire.get(), &sz);
    fn_close(hSub);
    if (rc != 0) return NMERR_INVALID_BLOB_;
    auto *b = new (std::nothrow) NppBlobObj();
    if (!b) return NMERR_OUT_OF_MEMORY_;
    if (!npp_deserialize_blob(wire.get(), sz, b)) { delete b; return NMERR_INVALID_BLOB_; }
    return npp_publish_blob(b, phBlob);
}

/* ---- Blob Validation & Filtering ---- */

static WINAPI DWORD tt_FindUnknownBlobCategories(HBLOB hBlob, const char *pOwnerName, const char *pKnownCategory, HBLOB hErrorBlob)
{
    if (!pOwnerName) return NMERR_INVALID_PARAMETER_;
    std::string own, known_cat;
    if (!read_guest_astr(pOwnerName, &own)) return NMERR_INVALID_PARAMETER_;
    if (pKnownCategory && !read_guest_astr(pKnownCategory, &known_cat)) return NMERR_INVALID_PARAMETER_;
    std::string own_l = ascii_lower(own), known_l = ascii_lower(known_cat);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr, *eb = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (hErrorBlob) npp_valid_blob_locked(s, hErrorBlob, &eb);
    auto io = b->data.find(own_l);
    if (io == b->data.end()) return NMERR_SUCCESS_;
    bool found_unknown = false;
    for (const auto &ckv : io->second) {
        if (!known_l.empty() && ckv.first == known_l) continue;
        if (known_l.empty() && (ckv.first == "networkinfo" || ckv.first == "config" ||
                                ckv.first == "locations" || ckv.first == "trigger")) continue;
        found_unknown = true;
        if (eb && !npp_set_str_locked(eb, own, ckv.first, "UnknownCategory", "TRUE"))
            return NMERR_OUT_OF_MEMORY_;
    }
    return found_unknown ? NMERR_UNKNOWN_CATEGORY_ : NMERR_SUCCESS_;
}

static WINAPI DWORD tt_FindUnknownBlobTags(HBLOB hBlob, const char *pOwnerName, const char *pCategoryName, const char *pKnownTag, HBLOB hErrorBlob)
{
    if (!pOwnerName || !pCategoryName) return NMERR_INVALID_PARAMETER_;
    std::string own, cat, known_tag;
    if (!read_guest_astr(pOwnerName, &own) || !read_guest_astr(pCategoryName, &cat)) return NMERR_INVALID_PARAMETER_;
    if (pKnownTag && !read_guest_astr(pKnownTag, &known_tag)) return NMERR_INVALID_PARAMETER_;
    std::string own_l = ascii_lower(own), cat_l = ascii_lower(cat), known_l = ascii_lower(known_tag);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr, *eb = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (hErrorBlob) npp_valid_blob_locked(s, hErrorBlob, &eb);
    auto io = b->data.find(own_l);
    if (io == b->data.end()) return NMERR_SUCCESS_;
    auto ic = io->second.find(cat_l);
    if (ic == io->second.end()) return NMERR_SUCCESS_;
    bool found_unknown = false;
    for (const auto &tkv : ic->second) {
        if (!known_l.empty() && tkv.first == known_l) continue;
        if (known_l.empty() && (tkv.first == "mactype" || tkv.first == "linkspeed" ||
                                tkv.first == "flags" || tkv.first == "name" || tkv.first == "remote")) continue;
        found_unknown = true;
        if (eb && !npp_set_str_locked(eb, own, cat, tkv.second.tag, "UnknownTag"))
            return NMERR_OUT_OF_MEMORY_;
    }
    return found_unknown ? NMERR_UNKNOWN_TAG_ : NMERR_SUCCESS_;
}

static bool ascii_ieq(std::string_view a, std::string_view b) noexcept
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static bool npp_blob_matches_filter_locked(const NppBlobObj *candidate, const NppBlobObj *filter)
{
    if (!filter) return true;
    for (const auto &okv : filter->data) {
        auto io = candidate->data.find(okv.first);
        if (io == candidate->data.end()) return false;
        for (const auto &ckv : okv.second) {
            auto ic = io->second.find(ckv.first);
            if (ic == io->second.end()) return false;
            for (const auto &tkv : ckv.second) {
                auto it = ic->second.find(tkv.first);
                if (it == ic->second.end() || it->second.values.empty()) return false;
                if (!tkv.second.values.empty() && !tkv.second.values[0].empty()) {
                    if (!ascii_ieq(it->second.values[0], tkv.second.values[0]))
                        return false;
                }
            }
        }
    }
    return true;
}

static WINAPI DWORD tt_FilterNPPBlob(HBLOB hBlob, HBLOB hFilterBlob)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr, *f = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return NMERR_INVALID_BLOB_;
    if (hFilterBlob && !npp_valid_blob_locked(s, hFilterBlob, &f)) return NMERR_INVALID_BLOB_;
    return npp_blob_matches_filter_locked(b, f) ? NMERR_SUCCESS_ : NMERR_NO_MATCHING_NPPS_;
}

static WINAPI BOOL tt_IsRemoteNPP(HBLOB hBlob)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    NppBlobObj *b = nullptr;
    if (!npp_valid_blob_locked(s, hBlob, &b)) return FALSE;
    if (b->has_netinfo && (b->netinfo.Flags & NETWORKINFO_FLAGS_REMOTE_NAL_)) return TRUE;
    std::string val;
    if (npp_get_str_locked(b, "NPP", "Config", "Remote", &val)) {
        if (ascii_ieq(val, "true") || val == "1") return TRUE;
    }
    if (npp_get_str_locked(b, "NPP", "Locations", "MachineName", &val) && !val.empty()) return TRUE;
    return FALSE;
}

static NppBlobObj *npp_make_default_adapter_blob()
{
    auto *b = new (std::nothrow) NppBlobObj();
    if (!b) return nullptr;
    b->has_netinfo = true;
    const BYTE mac[6] = { 0x02, 0x00, 0x54, 0x49, 0x54, 0x01 };
    memcpy(b->netinfo.PermanentAddr, mac, 6);
    memcpy(b->netinfo.CurrentAddr, mac, 6);
    b->netinfo.LinkSpeed = 1000000000u;
    b->netinfo.MacType = MAC_TYPE_ETHERNET_;
    b->netinfo.MaxFrameSize = 1514u;
    b->netinfo.Flags = 0u;
    b->netinfo.TimestampScaleFactor = 1u;
    memcpy(b->netinfo.NodeName, "TITANIA-NIC0", 13);
    b->netinfo.PModeSupported = TRUE;
    memcpy(b->netinfo.Comment, "Titania Virtual Ethernet", 25);
    if (!npp_set_str_locked(b, "NPP", "NetworkInfo", "MacType", "1") ||
        !npp_set_str_locked(b, "NPP", "NetworkInfo", "LinkSpeed", "1000000000") ||
        !npp_set_str_locked(b, "NPP", "Config", "Name", "Titania Virtual Ethernet") ||
        !npp_set_str_locked(b, "NPP", "Config", "InterfaceName", "eth0") ||
        !npp_set_str_locked(b, "NPP", "Config", "Remote", "FALSE")) {
        delete b;
        return nullptr;
    }
    return b;
}

static WINAPI DWORD tt_GetNPPBlobTable(HBLOB hFilterBlob, NppBlobTable **ppBlobTable)
{
    if (!tt::com_clear(ppBlobTable)) return NMERR_INVALID_PARAMETER_;
    NppBlobObj *cand = npp_make_default_adapter_blob();
    if (!cand) return NMERR_OUT_OF_MEMORY_;
    bool matched = true;
    uint64_t my_gen = 0;
    {
        NppToolsState &s = npp_state();
        tt::SysvScopedLock lk(s.mu);
        if (hFilterBlob) {
            NppBlobObj *f = nullptr;
            if (!npp_valid_blob_locked(s, hFilterBlob, &f)) { lk.unlock(); delete cand; return NMERR_INVALID_BLOB_; }
            matched = npp_blob_matches_filter_locked(cand, f);
        }
        if (matched) {
            if (!tt::try_hash_insert_probe(s.blobs)) {
                lk.unlock();
                delete cand;
                return NMERR_OUT_OF_MEMORY_;
            }
            my_gen = ++s.next_blob_gen;
            cand->gen = my_gen;
            s.blobs.insert(cand);
        }
    }
    if (!matched) {
        delete cand;
        return NMERR_NO_MATCHING_NPPS_;
    }
    auto *tbl = (NppBlobTable *)tt_heap_alloc(sizeof(NppBlobTable), true);
    if (!tbl) {
        bool owned = false;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            auto it = s.blobs.find(cand);
            if (it != s.blobs.end() && (*it)->gen == my_gen) { s.blobs.erase(it); owned = true; }
        }
        if (owned) delete cand;
        return NMERR_OUT_OF_MEMORY_;
    }
    tbl->dwNumBlobs = 1u;
    tbl->hBlobs[0] = (HBLOB)cand;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppBlobTable), tbl)) {
        tt_heap_free(tbl);
        bool owned = false;
        {
            NppToolsState &s = npp_state();
            tt::SysvScopedLock lk(s.mu);
            auto it = s.blobs.find(cand);
            if (it != s.blobs.end() && (*it)->gen == my_gen) { s.blobs.erase(it); owned = true; }
        }
        if (owned) delete cand;
        return NMERR_INVALID_PARAMETER_;
    }
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_DestroyNPPBlobTable(NppBlobTable *pBlobTable)
{
    DWORD count = 0;
    if (!pBlobTable || !tt_probe_peek_copy(&count, &pBlobTable->dwNumBlobs, sizeof(count)))
        return NMERR_INVALID_PARAMETER_;
    size_t arr_bytes = 0, sz = 0;
    if (!tt::checked_mul((size_t)count, sizeof(HBLOB), &arr_bytes) ||
        !tt::checked_add(sizeof(DWORD), arr_bytes, &sz) ||
        !tt_mem_readable(pBlobTable, sz)) return NMERR_INVALID_PARAMETER_;
    HBLOB small_blobs[16];
    std::vector<HBLOB> heap_blobs;
    HBLOB *snapped = small_blobs;
    if (count > 16u) {
        if (!tt::try_vec_grow(heap_blobs, count)) return NMERR_OUT_OF_MEMORY_;
        heap_blobs.resize(count);
        snapped = heap_blobs.data();
    }
    if (arr_bytes && !tt_probe_peek_copy(snapped, pBlobTable->hBlobs, arr_bytes))
        return NMERR_INVALID_PARAMETER_;
    for (DWORD i = 0; i < count; i++) {
        if (snapped[i]) tt_DestroyBlob(snapped[i]);
    }
    tt_heap_free(pBlobTable);
    return NMERR_SUCCESS_;
}

static WINAPI DWORD tt_GetNPPBlobFromUI(HWND hwnd, HBLOB hFilterBlob, HBLOB *phBlob)
{
    (void)hwnd;
    if (!tt::com_clear(phBlob)) return NMERR_INVALID_PARAMETER_;
    NppBlobTable *tbl = nullptr;
    DWORD rc = tt_GetNPPBlobTable(hFilterBlob, &tbl);
    if (rc != NMERR_SUCCESS_) return rc;
    if (!tbl || tbl->dwNumBlobs == 0) {
        if (tbl) tt_DestroyNPPBlobTable(tbl);
        return NMERR_NO_NPP_SELECTED_;
    }
    rc = tt_DuplicateBlob(tbl->hBlobs[0], phBlob);
    tt_DestroyNPPBlobTable(tbl);
    return rc;
}

static WINAPI DWORD tt_SelectNPPBlobFromTable(HWND hwnd, NppBlobTable *pBlobTable, HBLOB *phBlob)
{
    (void)hwnd;
    if (!tt_probe_out_ptr((void **)phBlob)) return NMERR_INVALID_PARAMETER_;
    NppBlobTable tbl{};
    if (!pBlobTable || !tt_probe_peek_copy(&tbl, pBlobTable, sizeof(tbl))) return NMERR_INVALID_PARAMETER_;
    if (tbl.dwNumBlobs == 0) return NMERR_NO_NPP_SELECTED_;
    return tt_DuplicateBlob(tbl.hBlobs[0], phBlob);
}

/* ---- COM INPP Interface returned by CreateNPPInterface ---- */
/* Standard NetMon NPP interface IIDs */
TT_GUID(IID_IRTC_,      0x798B7A60, 0x3A21, 0x11D1, 0xA2, 0x05, 0x00, 0xA0, 0xC9, 0x0A, 0x7A, 0x62);
TT_GUID(IID_IESP_,      0xA144D790, 0x7259, 0x11D1, 0xA2, 0x15, 0x00, 0xA0, 0xC9, 0x0A, 0x7A, 0x62);
TT_GUID(IID_IDelayedC_, 0x8F4C0B20, 0x3A21, 0x11D1, 0xA2, 0x05, 0x00, 0xA0, 0xC9, 0x0A, 0x7A, 0x62);
TT_GUID(IID_IStats_,    0x8C00C000, 0x3A21, 0x11D1, 0xA2, 0x05, 0x00, 0xA0, 0xC9, 0x0A, 0x7A, 0x62);

class NppInterfaceObj final : public IUnknown {
    std::atomic<LONG> ref_{1};
    bool connected_ = false;
    bool capturing_ = false;
    bool paused_ = false;
    HBLOB cfg_blob_ = nullptr;
public:
    explicit NppInterfaceObj(HBLOB b) : cfg_blob_(b) {}
    ~NppInterfaceObj() {
        if (cfg_blob_) tt_DestroyBlob(cfg_blob_);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IRTC_ || g == IID_IESP_ ||
            g == IID_IDelayedC_ || g == IID_IStats_) {
            return tt::com_publish(ppv, static_cast<IUnknown *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1) + 1u; }
    [[gnu::noinline]] ULONG WINAPI Release() override {
        ULONG r = (ULONG)ref_.fetch_sub(1) - 1u;
        if (r == 0) delete this;
        return r;
    }
    virtual HRESULT WINAPI Connect(HBLOB hInputBlob, DWORD statusCallback, void *framesCallback, void *userCtx, HBLOB hErrorBlob) {
        (void)hInputBlob; (void)statusCallback; (void)framesCallback; (void)userCtx; (void)hErrorBlob;
        connected_ = true;
        return S_OK;
    }
    virtual HRESULT WINAPI Disconnect(void) { connected_ = false; capturing_ = false; paused_ = false; return S_OK; }
    virtual HRESULT WINAPI QueryStatus(DWORD *pStatus) {
        return tt::com_poke_u32_ms(pStatus, capturing_ ? (paused_ ? 2u : 1u) : 0u) ? S_OK : E_POINTER;
    }
    virtual HRESULT WINAPI Configure(HBLOB hConfigBlob, HBLOB hErrorBlob) {
        (void)hConfigBlob; (void)hErrorBlob;
        return connected_ ? S_OK : (HRESULT)0x8000FFFFu;
    }
    virtual HRESULT WINAPI Start(void)  { if (!connected_) return (HRESULT)0x8000FFFFu; capturing_ = true; paused_ = false; return S_OK; }
    virtual HRESULT WINAPI Pause(void)  { if (!capturing_) return (HRESULT)0x8000FFFFu; paused_ = true; return S_OK; }
    virtual HRESULT WINAPI Resume(void) { if (!capturing_) return (HRESULT)0x8000FFFFu; paused_ = false; return S_OK; }
    virtual HRESULT WINAPI Stop(void)   { capturing_ = false; paused_ = false; return S_OK; }
};

static WINAPI TT_NOSP DWORD tt_CreateNPPInterface(HBLOB hBlob, const GUID *riid, void **ppvObject)
{
    if (!tt::com_clear(ppvObject)) return NMERR_INVALID_PARAMETER_;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return NMERR_INVALID_PARAMETER_;
    HBLOB dup = nullptr;
    DWORD rc = tt_DuplicateBlob(hBlob, &dup);
    if (rc != NMERR_SUCCESS_) return rc;
    auto *obj = new (std::nothrow) NppInterfaceObj(dup);
    if (!obj) { tt_DestroyBlob(dup); return NMERR_OUT_OF_MEMORY_; }
    HRESULT hr = obj->QueryInterface(g, ppvObject);
    obj->Release();
    return (hr >= 0) ? NMERR_SUCCESS_ : (hr == E_POINTER ? NMERR_INVALID_PARAMETER_ : NMERR_NO_INTERFACE_);
}

/* ---- NmHeap Allocator & Entry Tracking ---- */

static WINAPI void *tt_NmHeapAllocate(DWORD dwBytes)
{
    NppToolsState &s = npp_state();
    {
        tt::SysvScopedLock lk(s.mu);
        if (dwBytes > s.heap_max_size || s.heap_cur_size > s.heap_max_size - (size_t)dwBytes)
            return nullptr;
        s.heap_cur_size += dwBytes;
    }
    void *p = tt_heap_alloc(dwBytes ? dwBytes : 1u, true);
    bool oom = false;
    {
        tt::SysvScopedLock lk(s.mu);
        if (!p || (s.heap_allocs.find(p) == s.heap_allocs.end() && !tt::try_hash_insert_probe(s.heap_allocs))) {
            s.heap_cur_size = (s.heap_cur_size >= dwBytes) ? (s.heap_cur_size - dwBytes) : 0;
            oom = true;
        } else {
            s.heap_allocs[p] = dwBytes;
        }
    }
    if (oom) {
        if (p) tt_heap_free(p);
        return nullptr;
    }
    return p;
}

static WINAPI BOOL tt_NmHeapFree(void *lpMem)
{
    if (!lpMem) return TRUE;
    NppToolsState &s = npp_state();
    {
        tt::SysvScopedLock lk(s.mu);
        auto it = s.heap_allocs.find(lpMem);
        if (it == s.heap_allocs.end()) return FALSE;
        s.heap_cur_size = (s.heap_cur_size >= it->second) ? (s.heap_cur_size - it->second) : 0;
        s.heap_allocs.erase(it);
    }
    tt_heap_free(lpMem);
    return TRUE;
}

static WINAPI void *tt_NmHeapReallocate(void *lpMem, DWORD dwBytes)
{
    if (!lpMem) return tt_NmHeapAllocate(dwBytes);
    NppToolsState &s = npp_state();
    tt::UnwindLock lk(s.mu);
    auto it = s.heap_allocs.find(lpMem);
    if (it == s.heap_allocs.end()) return nullptr;
    size_t old_sz = it->second;
    size_t base = (s.heap_cur_size >= old_sz) ? (s.heap_cur_size - old_sz) : 0;
    if (dwBytes > s.heap_max_size || base > s.heap_max_size - (size_t)dwBytes) return nullptr;
    void *np = tt_heap_realloc(lpMem, dwBytes ? dwBytes : 1u, true);
    if (!np) return nullptr;
    if (np == lpMem) {
        it->second = dwBytes;
    } else {
        auto dst = s.heap_allocs.find(np);
        if (dst != s.heap_allocs.end()) {
            base = (base >= dst->second) ? (base - dst->second) : 0;
            dst->second = dwBytes;
            s.heap_allocs.erase(it);
        } else {
            auto nh = s.heap_allocs.extract(it);
            nh.key() = np;
            nh.mapped() = dwBytes;
            s.heap_allocs.insert(std::move(nh));
        }
    }
    s.heap_cur_size = base + dwBytes;
    return np;
}

static WINAPI DWORD tt_NmHeapSize(void *lpMem)
{
    if (!lpMem) return 0;
    NppToolsState &s = npp_state();
    tt::ScopedLock lk(s.mu);
    auto it = s.heap_allocs.find(lpMem);
    return (it != s.heap_allocs.end()) ? (DWORD)it->second : 0u;
}

static WINAPI DWORD tt_NmHeapSetMaxSize(DWORD dwMaxSize)
{
    NppToolsState &s = npp_state();
    tt::ScopedLock lk(s.mu);
    DWORD prev = (DWORD)std::min(s.heap_max_size, (size_t)0xFFFFFFFFu);
    if (dwMaxSize > 0) s.heap_max_size = dwMaxSize;
    return prev;
}

static WINAPI BOOL tt_NmAddUsedEntry(void *pEntry)
{
    if (!pEntry) return FALSE;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    if (s.used_entries.find(pEntry) != s.used_entries.end()) return FALSE;
    if (!tt::try_hash_insert_probe(s.used_entries)) return FALSE;
    return s.used_entries.insert(pEntry).second ? TRUE : FALSE;
}

static WINAPI BOOL tt_NmRemoveUsedEntry(void *pEntry)
{
    if (!pEntry) return FALSE;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    return s.used_entries.erase(pEntry) > 0 ? TRUE : FALSE;
}

/* ---- Event System (RaiseNMEvent is __cdecl per netmon.h!) ---- */

static CDECL BOOL tt_RaiseNMEvent(HMODULE hInstance, WORD EventType, DWORD EventID, WORD nStrings, const char **aInsertStrs, void *lpvData, DWORD dwDataSize)
{
    if (dwDataSize > 0 && !lpvData) return FALSE;
    NppEventRecord rec;
    rec.hinst = hInstance;
    rec.type = EventType;
    rec.id = EventID;
    if (nStrings > 0) {
        size_t ptr_bytes = 0;
        if (!aInsertStrs || !tt::checked_mul((size_t)nStrings, sizeof(const char *), &ptr_bytes) ||
            !tt_mem_readable(aInsertStrs, ptr_bytes)) return FALSE;
        for (WORD i = 0; i < nStrings; i++) {
            std::string ins;
            if (aInsertStrs[i] && read_guest_astr(aInsertStrs[i], &ins)) {
                if (!tt::try_vec_grow(rec.inserts, rec.inserts.size() + 1u)) return FALSE;
                rec.inserts.push_back(std::move(ins));
            }
        }
    }
    if (dwDataSize > 0) {
        size_t probe = 0;
        if ((size_t)dwDataSize > rec.payload.max_size() ||
            !tt::checked_add((size_t)dwDataSize, (size_t)64u, &probe) || !tt::try_alloc_probe(probe))
            return FALSE;
        rec.payload.resize(dwDataSize);
        if (!tt_peek_copy(rec.payload.data(), lpvData, dwDataSize)) return FALSE;
    }
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    if (!tt::try_vec_grow(s.events, s.events.size() + 1u)) return FALSE;
    s.events.push_back(std::move(rec));
    return TRUE;
}

static WINAPI BOOL tt_SendEvent(void *pEventData)
{
    if (!pEventData || !tt_mem_readable(pEventData, sizeof(DWORD))) return FALSE;
    DWORD ev_id = 0;
    memcpy(&ev_id, pEventData, sizeof(ev_id));
    NppEventRecord rec;
    rec.id = ev_id;
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    if (!tt::try_vec_grow(s.events, s.events.size() + 1u)) return FALSE;
    s.events.push_back(std::move(rec));
    return TRUE;
}

static WINAPI void tt_ClearEventData(void *pEventData)
{
    if (pEventData && tt_mem_writable(pEventData, sizeof(DWORD)))
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pEventData), 0u);
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    s.events.clear();
}

static WINAPI void tt_ReleaseEventSystem(void)
{
    NppToolsState &s = npp_state();
    tt::SysvScopedLock lk(s.mu);
    s.events.clear();
    s.events.shrink_to_fit();
}

/* ---- String & Registry Utility Helpers ---- */

static WINAPI const char *tt_FindOneOf(const char *pSrc, const char *pMatch)
{
    if (!pSrc || !pMatch) return nullptr;
    size_t src_len = 0, m_len = 0;
    if (!tt_peek_len(pSrc, &src_len) || !tt_peek_len(pMatch, &m_len))
        return nullptr;
    bool lut[256]{};
    unsigned char buf[2048];
    for (size_t off = 0; off < m_len; ) {
        size_t n = std::min(sizeof(buf), m_len - off);
        if (!tt_peek_copy(buf, pMatch + off, n)) return nullptr;
        for (size_t j = 0; j < n; j++) lut[buf[j]] = true;
        off += n;
    }
    for (size_t off = 0; off < src_len; ) {
        size_t n = std::min(sizeof(buf), src_len - off);
        if (!tt_peek_copy(buf, pSrc + off, n)) return nullptr;
        for (size_t i = 0; i < n; i++) {
            if (lut[buf[i]]) return pSrc + off + i;
        }
        off += n;
    }
    return nullptr;
}

static WINAPI BOOL tt_SubkeyExists(HKEY hKey, const char *szSubkey)
{
    if (!hKey || !szSubkey) return FALSE;
    std::string sub;
    if (!read_guest_astr(szSubkey, &sub)) return FALSE;
    static void *s_open = nullptr, *s_close = nullptr;
    auto fn_open  = (pfn_RegOpenKeyExA)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExA");
    auto fn_close = (pfn_RegCloseKey)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!fn_open || !fn_close) return FALSE;
    HKEY hSub = nullptr;
    if (fn_open(hKey, sub.c_str(), 0, 0x20019u /* KEY_READ */, &hSub) != 0) return FALSE;
    fn_close(hSub);
    return TRUE;
}

static WINAPI LONG tt_recursiveDeleteKey(HKEY hKeyParent, const char *lpszKeyChild)
{
    if (!hKeyParent || !lpszKeyChild) return 87L; /* ERROR_INVALID_PARAMETER */
    std::string sub;
    if (!read_guest_astr(lpszKeyChild, &sub) || sub.find_first_not_of('\\') == sub.npos) return 87L;   /* ("\": the parent itself) */
    std::u16string wide;
    if (!tt_acp_to_u16(sub.c_str(), sub.size(), wide)) return 87L;
    if (!tt_reg_delete_tree(hKeyParent, wide)) return 0;
    static void *s_delkey = nullptr;
    auto fn_delkey  = (pfn_RegDeleteKeyA)tt_cached_builtin(&s_delkey, "advapi32", "RegDeleteKeyA");
    return fn_delkey ? fn_delkey(hKeyParent, sub.c_str()) : 2L;
}

static WINAPI BOOL tt_setKeyAndValue(const char *pszKey, const char *pszSubkey, const char *pszValue)
{
    if (!pszKey) return FALSE;
    std::string key, sub, val;
    if (!read_guest_astr(pszKey, &key) || key.empty()) return FALSE;
    if (pszSubkey && !read_guest_astr(pszSubkey, &sub)) return FALSE;
    if (pszValue && !read_guest_astr(pszValue, &val)) return FALSE;
    std::string full = sub.empty() ? key : (key + "\\" + sub);
    static void *s_create = nullptr, *s_set = nullptr, *s_close = nullptr;
    auto fn_create = (pfn_RegCreateKeyExA)tt_cached_builtin(&s_create, "advapi32", "RegCreateKeyExA");
    auto fn_set    = (pfn_RegSetValueExA)tt_cached_builtin(&s_set, "advapi32", "RegSetValueExA");
    auto fn_close  = (pfn_RegCloseKey)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!fn_create || !fn_set || !fn_close) return FALSE;
    HKEY hSub = nullptr;
    HKEY hkcr = (HKEY)(uintptr_t)0x80000000u; /* HKEY_CLASSES_ROOT */
    LONG rc = fn_create(hkcr, full.c_str(), 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, &hSub, nullptr);
    if (rc != 0) return FALSE;
    if (pszValue) {
        rc = fn_set(hSub, nullptr, 0, 1u /* REG_SZ */, (const BYTE *)val.c_str(), (DWORD)(val.size() + 1u));
    }
    fn_close(hSub);
    return (rc == 0) ? TRUE : FALSE;
}

} // namespace tt_p3_nobuiltin_c

using namespace tt_p3_nobuiltin_c;

/* ================================================================== Export Tables */

TT_EXPORTS("chakra", chakra_p3c,
    { "CreateChakraEngine",                           (void *)tt_CreateChakraEngine },
    { "DllCanUnloadNow",                              (void *)tt_chakra_DllCanUnloadNow },
    { "DllGetClassObject",                            (void *)tt_chakra_DllGetClassObject },
    { "DllRegisterServer",                            (void *)tt_chakra_DllRegisterServer },
    { "DllUnregisterServer",                          (void *)tt_chakra_DllUnregisterServer },
    { "DumpDiagInfo",                                 (void *)tt_DumpDiagInfo },
    { "JsAddRef",                                     (void *)tt_JsAddRef },
    { "JsBoolToBoolean",                              (void *)tt_JsBoolToBoolean },
    { "JsBooleanToBool",                              (void *)tt_JsBooleanToBool },
    { "JsCallFunction",                               (void *)tt_JsCallFunction },
    { "JsCollectGarbage",                             (void *)tt_JsCollectGarbage },
    { "JsConstructObject",                            (void *)tt_JsConstructObject },
    { "JsConvertValueToBoolean",                      (void *)tt_JsConvertValueToBoolean },
    { "JsConvertValueToNumber",                       (void *)tt_JsConvertValueToNumber },
    { "JsConvertValueToObject",                       (void *)tt_JsConvertValueToObject },
    { "JsConvertValueToString",                       (void *)tt_JsConvertValueToString },
    { "JsCreateArray",                                (void *)tt_JsCreateArray },
    { "JsCreateArrayBuffer",                          (void *)tt_JsCreateArrayBuffer },
    { "JsCreateContext",                              (void *)tt_JsCreateContext },
    { "JsCreateDataView",                             (void *)tt_JsCreateDataView },
    { "JsCreateError",                                (void *)tt_JsCreateError },
    { "JsCreateExternalArrayBuffer",                  (void *)tt_JsCreateExternalArrayBuffer },
    { "JsCreateExternalObject",                       (void *)tt_JsCreateExternalObject },
    { "JsCreateFunction",                             (void *)tt_JsCreateFunction },
    { "JsCreateNamedFunction",                        (void *)tt_JsCreateNamedFunction },
    { "JsCreateObject",                               (void *)tt_JsCreateObject },
    { "JsCreateRangeError",                           (void *)tt_JsCreateRangeError },
    { "JsCreateReferenceError",                       (void *)tt_JsCreateReferenceError },
    { "JsCreateRuntime",                              (void *)tt_JsCreateRuntime },
    { "JsCreateSymbol",                               (void *)tt_JsCreateSymbol },
    { "JsCreateSyntaxError",                          (void *)tt_JsCreateSyntaxError },
    { "JsCreateThreadService",                        (void *)tt_JsCreateThreadService },
    { "JsCreateTypeError",                            (void *)tt_JsCreateTypeError },
    { "JsCreateTypedArray",                           (void *)tt_JsCreateTypedArray },
    { "JsCreateURIError",                             (void *)tt_JsCreateURIError },
    { "JsDefineProperty",                             (void *)tt_JsDefineProperty },
    { "JsDeleteIndexedProperty",                      (void *)tt_JsDeleteIndexedProperty },
    { "JsDeleteProperty",                             (void *)tt_JsDeleteProperty },
    { "JsDisableRuntimeExecution",                    (void *)tt_JsDisableRuntimeExecution },
    { "JsDiscardBackgroundParse",                     (void *)tt_JsDiscardBackgroundParse },
    { "JsDisposeRuntime",                             (void *)tt_JsDisposeRuntime },
    { "JsDoubleToNumber",                             (void *)tt_JsDoubleToNumber },
    { "JsEnableRuntimeExecution",                     (void *)tt_JsEnableRuntimeExecution },
    { "JsEnumerateHeap",                              (void *)tt_JsEnumerateHeap },
    { "JsEquals",                                     (void *)tt_JsEquals },
    { "JsGetAndClearException",                       (void *)tt_JsGetAndClearException },
    { "JsGetArrayBufferStorage",                      (void *)tt_JsGetArrayBufferStorage },
    { "JsGetContextData",                             (void *)tt_JsGetContextData },
    { "JsGetContextOfObject",                         (void *)tt_JsGetContextOfObject },
    { "JsGetCurrentContext",                          (void *)tt_JsGetCurrentContext },
    { "JsGetDataViewStorage",                         (void *)tt_JsGetDataViewStorage },
    { "JsGetExtensionAllowed",                        (void *)tt_JsGetExtensionAllowed },
    { "JsGetExternalData",                            (void *)tt_JsGetExternalData },
    { "JsGetFalseValue",                              (void *)tt_JsGetFalseValue },
    { "JsGetGlobalObject",                            (void *)tt_JsGetGlobalObject },
    { "JsGetIndexedPropertiesExternalData",           (void *)tt_JsGetIndexedPropertiesExternalData },
    { "JsGetIndexedProperty",                         (void *)tt_JsGetIndexedProperty },
    { "JsGetNullValue",                               (void *)tt_JsGetNullValue },
    { "JsGetOwnPropertyDescriptor",                   (void *)tt_JsGetOwnPropertyDescriptor },
    { "JsGetOwnPropertyNames",                        (void *)tt_JsGetOwnPropertyNames },
    { "JsGetOwnPropertySymbols",                      (void *)tt_JsGetOwnPropertySymbols },
    { "JsGetProperty",                                (void *)tt_JsGetProperty },
    { "JsGetPropertyIdFromName",                      (void *)tt_JsGetPropertyIdFromName },
    { "JsGetPropertyIdFromSymbol",                    (void *)tt_JsGetPropertyIdFromSymbol },
    { "JsGetPropertyIdType",                          (void *)tt_JsGetPropertyIdType },
    { "JsGetPropertyNameFromId",                      (void *)tt_JsGetPropertyNameFromId },
    { "JsGetPrototype",                               (void *)tt_JsGetPrototype },
    { "JsGetRuntime",                                 (void *)tt_JsGetRuntime },
    { "JsGetRuntimeMemoryLimit",                      (void *)tt_JsGetRuntimeMemoryLimit },
    { "JsGetRuntimeMemoryUsage",                      (void *)tt_JsGetRuntimeMemoryUsage },
    { "JsGetStringLength",                            (void *)tt_JsGetStringLength },
    { "JsGetSymbolFromPropertyId",                    (void *)tt_JsGetSymbolFromPropertyId },
    { "JsGetTrueValue",                               (void *)tt_JsGetTrueValue },
    { "JsGetTypedArrayInfo",                          (void *)tt_JsGetTypedArrayInfo },
    { "JsGetTypedArrayStorage",                       (void *)tt_JsGetTypedArrayStorage },
    { "JsGetUndefinedValue",                          (void *)tt_JsGetUndefinedValue },
    { "JsGetValueType",                               (void *)tt_JsGetValueType },
    { "JsHasException",                               (void *)tt_JsHasException },
    { "JsHasExternalData",                            (void *)tt_JsHasExternalData },
    { "JsHasIndexedPropertiesExternalData",           (void *)tt_JsHasIndexedPropertiesExternalData },
    { "JsHasIndexedProperty",                         (void *)tt_JsHasIndexedProperty },
    { "JsHasProperty",                                (void *)tt_JsHasProperty },
    { "JsIdle",                                       (void *)tt_JsIdle },
    { "JsInitializeJITServer",                        (void *)tt_JsInitializeJITServer },
    { "JsInspectableToObject",                        (void *)tt_JsInspectableToObject },
    { "JsInstanceOf",                                 (void *)tt_JsInstanceOf },
    { "JsIntToNumber",                                (void *)tt_JsIntToNumber },
    { "JsIsEnumeratingHeap",                          (void *)tt_JsIsEnumeratingHeap },
    { "JsIsRuntimeExecutionDisabled",                 (void *)tt_JsIsRuntimeExecutionDisabled },
    { "JsNumberToDouble",                             (void *)tt_JsNumberToDouble },
    { "JsNumberToInt",                                (void *)tt_JsNumberToInt },
    { "JsObjectToInspectable",                        (void *)tt_JsObjectToInspectable },
    { "JsParseScript",                                (void *)tt_JsParseScript },
    { "JsParseScriptWithAttributes",                  (void *)tt_JsParseScriptWithAttributes },
    { "JsParseSerializedScript",                      (void *)tt_JsParseSerializedScript },
    { "JsParseSerializedScriptWithCallback",          (void *)tt_JsParseSerializedScriptWithCallback },
    { "JsPointerToString",                            (void *)tt_JsPointerToString },
    { "JsPreventExtension",                           (void *)tt_JsPreventExtension },
    { "JsProjectWinRTNamespace",                      (void *)tt_JsProjectWinRTNamespace },
    { "JsQueueBackgroundParse",                       (void *)tt_JsQueueBackgroundParse },
    { "JsRelease",                                    (void *)tt_JsRelease },
    { "JsRunScript",                                  (void *)tt_JsRunScript },
    { "JsRunSerializedScript",                        (void *)tt_JsRunSerializedScript },
    { "JsRunSerializedScriptWithCallback",            (void *)tt_JsRunSerializedScriptWithCallback },
    { "JsSerializeScript",                            (void *)tt_JsSerializeScript },
    { "JsSetContextData",                             (void *)tt_JsSetContextData },
    { "JsSetCurrentContext",                          (void *)tt_JsSetCurrentContext },
    { "JsSetException",                               (void *)tt_JsSetException },
    { "JsSetExternalData",                            (void *)tt_JsSetExternalData },
    { "JsSetIndexedPropertiesToExternalData",         (void *)tt_JsSetIndexedPropertiesToExternalData },
    { "JsSetIndexedProperty",                         (void *)tt_JsSetIndexedProperty },
    { "JsSetObjectBeforeCollectCallback",             (void *)tt_JsSetObjectBeforeCollectCallback },
    { "JsSetProjectionEnqueueCallback",               (void *)tt_JsSetProjectionEnqueueCallback },
    { "JsSetPromiseContinuationCallback",             (void *)tt_JsSetPromiseContinuationCallback },
    { "JsSetProperty",                                (void *)tt_JsSetProperty },
    { "JsSetPrototype",                               (void *)tt_JsSetPrototype },
    { "JsSetRuntimeBeforeCollectCallback",            (void *)tt_JsSetRuntimeBeforeCollectCallback },
    { "JsSetRuntimeMemoryAllocationCallback",         (void *)tt_JsSetRuntimeMemoryAllocationCallback },
    { "JsSetRuntimeMemoryLimit",                      (void *)tt_JsSetRuntimeMemoryLimit },
    { "JsStartDebugging",                             (void *)tt_JsStartDebugging },
    { "JsStartProfiling",                             (void *)tt_JsStartProfiling },
    { "JsStopProfiling",                              (void *)tt_JsStopProfiling },
    { "JsStrictEquals",                               (void *)tt_JsStrictEquals },
    { "JsStringToPointer",                            (void *)tt_JsStringToPointer },
    { "JsValueToVariant",                             (void *)tt_JsValueToVariant },
    { "JsVarAddRef",                                  (void *)tt_JsVarAddRef },
    { "JsVarRelease",                                 (void *)tt_JsVarRelease },
    { "JsVarToExtension",                             (void *)tt_JsVarToExtension },
    { "JsVarToScriptDirect",                          (void *)tt_JsVarToScriptDirect },
    { "JsVariantToValue",                             (void *)tt_JsVariantToValue },
    { "MemProtectHeapAddRootSection",                 (void *)tt_MemProtectHeapAddRootSection },
    { "MemProtectHeapCollect",                        (void *)tt_MemProtectHeapCollect },
    { "MemProtectHeapCreate",                         (void *)tt_MemProtectHeapCreate },
    { "MemProtectHeapDestroy",                        (void *)tt_MemProtectHeapDestroy },
    { "MemProtectHeapDisableCollection",              (void *)tt_MemProtectHeapDisableCollection },
    { "MemProtectHeapIsValidObject",                  (void *)tt_MemProtectHeapIsValidObject },
    { "MemProtectHeapMemSize",                        (void *)tt_MemProtectHeapMemSize },
    { "MemProtectHeapNotifyCurrentThreadDetach",      (void *)tt_MemProtectHeapNotifyCurrentThreadDetach },
    { "MemProtectHeapProtectCurrentThread",           (void *)tt_MemProtectHeapProtectCurrentThread },
    { "MemProtectHeapRemoveRootSection",              (void *)tt_MemProtectHeapRemoveRootSection },
    { "MemProtectHeapReportHeapSize",                 (void *)tt_MemProtectHeapReportHeapSize },
    { "MemProtectHeapRootAlloc",                      (void *)tt_MemProtectHeapRootAlloc },
    { "MemProtectHeapRootAllocLeaf",                  (void *)tt_MemProtectHeapRootAllocLeaf },
    { "MemProtectHeapRootRealloc",                    (void *)tt_MemProtectHeapRootRealloc },
    { "MemProtectHeapRootReallocLeaf",                (void *)tt_MemProtectHeapRootReallocLeaf },
    { "MemProtectHeapSynchronizeWithCollector",       (void *)tt_MemProtectHeapSynchronizeWithCollector },
    { "MemProtectHeapUnprotectCurrentThread",         (void *)tt_MemProtectHeapUnprotectCurrentThread },
    { "MemProtectHeapUnrootAndZero",                  (void *)tt_MemProtectHeapUnrootAndZero },
    { "RecyclerNativeHeapAddExternalMemoryUsage",     (void *)tt_RecyclerNativeHeapAddExternalMemoryUsage },
    { "RecyclerNativeHeapAllocLeaf",                  (void *)tt_RecyclerNativeHeapAllocLeaf },
    { "RecyclerNativeHeapAllocLeafFinalized",         (void *)tt_RecyclerNativeHeapAllocLeafFinalized },
    { "RecyclerNativeHeapAllocTraced",                (void *)tt_RecyclerNativeHeapAllocTraced },
    { "RecyclerNativeHeapAllocTracedFinalized",       (void *)tt_RecyclerNativeHeapAllocTracedFinalized },
    { "RecyclerNativeHeapCollectGarbageInThread",     (void *)tt_RecyclerNativeHeapCollectGarbageInThread },
    { "RecyclerNativeHeapCreateWeakReference",        (void *)tt_RecyclerNativeHeapCreateWeakReference },
    { "RecyclerNativeHeapGetRealAddressFromInterior", (void *)tt_RecyclerNativeHeapGetRealAddressFromInterior },
    { "RecyclerNativeHeapGetStrongReference",         (void *)tt_RecyclerNativeHeapGetStrongReference },
    { "RecyclerNativeHeapHasWeakReferenceCleanupOccurred", (void *)tt_RecyclerNativeHeapHasWeakReferenceCleanupOccurred },
    { "RecyclerNativeHeapRootAddRef",                 (void *)tt_RecyclerNativeHeapRootAddRef },
    { "RecyclerNativeHeapRootRelease",                (void *)tt_RecyclerNativeHeapRootRelease })

TT_EXPORTS("npptools", npptools_p3c,
    { "ClearEventData",                (void *)tt_ClearEventData },
    { "CreateBlob",                    (void *)tt_CreateBlob },
    { "CreateNPPInterface",            (void *)tt_CreateNPPInterface },
    { "DestroyBlob",                   (void *)tt_DestroyBlob },
    { "DestroyNPPBlobTable",           (void *)tt_DestroyNPPBlobTable },
    { "DuplicateBlob",                 (void *)tt_DuplicateBlob },
    { "FilterNPPBlob",                 (void *)tt_FilterNPPBlob },
    { "FindOneOf",                     (void *)tt_FindOneOf },
    { "FindUnknownBlobCategories",     (void *)tt_FindUnknownBlobCategories },
    { "FindUnknownBlobTags",           (void *)tt_FindUnknownBlobTags },
    { "GetBoolFromBlob",               (void *)tt_GetBoolFromBlob },
    { "GetClassIDFromBlob",            (void *)tt_GetClassIDFromBlob },
    { "GetDwordFromBlob",              (void *)tt_GetDwordFromBlob },
    { "GetMacAddressFromBlob",         (void *)tt_GetMacAddressFromBlob },
    { "GetNPPAddressFilterFromBlob",   (void *)tt_GetNPPAddressFilterFromBlob },
    { "GetNPPBlobFromUI",              (void *)tt_GetNPPBlobFromUI },
    { "GetNPPBlobTable",               (void *)tt_GetNPPBlobTable },
    { "GetNPPEtypeSapFilter",          (void *)tt_GetNPPEtypeSapFilter },
    { "GetNPPMacTypeAsNumber",         (void *)tt_GetNPPMacTypeAsNumber },
    { "GetNPPPatternFilterFromBlob",   (void *)tt_GetNPPPatternFilterFromBlob },
    { "GetNPPTriggerFromBlob",         (void *)tt_GetNPPTriggerFromBlob },
    { "GetNetworkInfoFromBlob",        (void *)tt_GetNetworkInfoFromBlob },
    { "GetStringFromBlob",             (void *)tt_GetStringFromBlob },
    { "GetStringsFromBlob",            (void *)tt_GetStringsFromBlob },
    { "IsRemoteNPP",                   (void *)tt_IsRemoteNPP },
    { "LockBlob",                      (void *)tt_LockBlob },
    { "MarshalBlob",                   (void *)tt_MarshalBlob },
    { "MergeBlob",                     (void *)tt_MergeBlob },
    { "NmAddUsedEntry",                (void *)tt_NmAddUsedEntry },
    { "NmHeapAllocate",                (void *)tt_NmHeapAllocate },
    { "NmHeapFree",                    (void *)tt_NmHeapFree },
    { "NmHeapReallocate",              (void *)tt_NmHeapReallocate },
    { "NmHeapSetMaxSize",              (void *)tt_NmHeapSetMaxSize },
    { "NmHeapSize",                    (void *)tt_NmHeapSize },
    { "NmRemoveUsedEntry",             (void *)tt_NmRemoveUsedEntry },
    { "RaiseNMEvent",                  (void *)tt_RaiseNMEvent },
    { "ReadBlobFromFile",              (void *)tt_ReadBlobFromFile },
    { "RegCreateBlobKey",              (void *)tt_RegCreateBlobKey },
    { "RegOpenBlobKey",                (void *)tt_RegOpenBlobKey },
    { "ReleaseEventSystem",            (void *)tt_ReleaseEventSystem },
    { "RemoveFromBlob",                (void *)tt_RemoveFromBlob },
    { "SelectNPPBlobFromTable",        (void *)tt_SelectNPPBlobFromTable },
    { "SendEvent",                     (void *)tt_SendEvent },
    { "SetBoolInBlob",                 (void *)tt_SetBoolInBlob },
    { "SetClassIDInBlob",              (void *)tt_SetClassIDInBlob },
    { "SetDwordInBlob",                (void *)tt_SetDwordInBlob },
    { "SetMacAddressInBlob",           (void *)tt_SetMacAddressInBlob },
    { "SetNPPAddressFilterInBlob",     (void *)tt_SetNPPAddressFilterInBlob },
    { "SetNPPEtypeSapFilter",          (void *)tt_SetNPPEtypeSapFilter },
    { "SetNPPPatternFilterInBlob",     (void *)tt_SetNPPPatternFilterInBlob },
    { "SetNPPTriggerInBlob",           (void *)tt_SetNPPTriggerInBlob },
    { "SetNetworkInfoInBlob",          (void *)tt_SetNetworkInfoInBlob },
    { "SetStringInBlob",               (void *)tt_SetStringInBlob },
    { "SubkeyExists",                  (void *)tt_SubkeyExists },
    { "UnMarshalBlob",                 (void *)tt_UnMarshalBlob },
    { "UnlockBlob",                    (void *)tt_UnlockBlob },
    { "WriteBlobToFile",               (void *)tt_WriteBlobToFile },
    { "WriteCrackedBlobToFile",        (void *)tt_WriteCrackedBlobToFile },
    { "recursiveDeleteKey",            (void *)tt_recursiveDeleteKey },
    { "setKeyAndValue",                (void *)tt_setKeyAndValue })
