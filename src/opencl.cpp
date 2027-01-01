/*
 * OpenCL ICD loader bridge (opencl.dll -> host libOpenCL.so.1)
 *
 * Bridges all OpenCL 1.0-1.2+ (and 2.0-3.0) C API entry points from Windows ABI
 * (MS x64 ABI / i386 __stdcall) to the host Linux SysV libOpenCL.so.1 ICD loader.
 *
 * Safety & ABI invariants:
 *   - Gracefully handles absent libOpenCL.so.1 or 0 host ICD platforms
 *     (returns CL_PLATFORM_NOT_FOUND_KHR / 0 platforms / CL_INVALID_* cleanly).
 *   - Every Windows CL_CALLBACK (WINAPI/__stdcall) is wrapped by a host SysV
 *     trampoline that attaches foreign host threads via tt_ensure_thread() and
 *     uses an opaque integer ID table so stale/asynchronous callbacks can never
 *     cause use-after-free or stack/ABI corruption.
 *   - clGetExtensionFunctionAddress[ForPlatform] NEVER returns raw host SysV
 *     function pointers to Windows guest code — only Titania WINAPI thunks.
 *   - Untrusted guest pointers and out-parameters are probed via tt_mem_readable /
 *     tt_mem_writable and accessed alignment-safely via memcpy.
 *   - OpenCL 64-bit scalar types (cl_ulong, cl_bitfield, cl_properties) are
 *     always 64-bit on both x86_64 and i386; size_t / cl_context_properties are
 *     pointer-sized.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include <atomic>
#include <dlfcn.h>
#include <memory>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <string>
#include <unordered_map>
#include <vector>

extern void tt_set_driver_exe_name(void);   /* opengl.cpp */
extern "C" void tt_nostop_refresh(void);

namespace {

/* ---- OpenCL ABI types (header-independent, Windows/Linux width-matched) ---- */

typedef int32_t  cl_int;
typedef uint32_t cl_uint;
typedef int64_t  cl_long;
typedef uint64_t cl_ulong;
typedef uint32_t cl_bool;
typedef cl_ulong cl_bitfield;
typedef cl_ulong cl_properties;

typedef cl_bitfield cl_device_type;
typedef cl_uint     cl_platform_info;
typedef cl_uint     cl_device_info;
typedef cl_bitfield cl_device_exec_capabilities;
typedef cl_bitfield cl_command_queue_properties;
typedef intptr_t    cl_context_properties;
typedef cl_uint     cl_context_info;
typedef cl_properties cl_queue_properties;
typedef cl_uint     cl_command_queue_info;
typedef cl_uint     cl_channel_order;
typedef cl_uint     cl_channel_type;
typedef cl_bitfield cl_mem_flags;
typedef cl_bitfield cl_svm_mem_flags;
typedef cl_uint     cl_mem_object_type;
typedef cl_uint     cl_mem_info;
typedef cl_bitfield cl_mem_migration_flags;
typedef cl_uint     cl_image_info;
typedef cl_uint     cl_buffer_create_type;
typedef cl_uint     cl_addressing_mode;
typedef cl_uint     cl_filter_mode;
typedef cl_uint     cl_sampler_info;
typedef cl_properties cl_sampler_properties;
typedef cl_bitfield cl_map_flags;
typedef cl_uint     cl_pipe_info;
typedef intptr_t    cl_pipe_properties;
typedef cl_uint     cl_program_info;
typedef cl_uint     cl_program_build_info;
typedef cl_uint     cl_kernel_info;
typedef cl_uint     cl_kernel_arg_info;
typedef cl_uint     cl_kernel_work_group_info;
typedef cl_uint     cl_kernel_sub_group_info;
typedef cl_uint     cl_kernel_exec_info;
typedef cl_uint     cl_event_info;
typedef cl_uint     cl_profiling_info;
typedef intptr_t    cl_device_partition_property;
typedef cl_ulong    cl_device_partition_property_ext;
typedef cl_properties cl_mem_properties;

typedef uint32_t cl_GLuint;
typedef int32_t  cl_GLint;
typedef uint32_t cl_GLenum;
typedef cl_uint  cl_gl_object_type;
typedef cl_uint  cl_gl_texture_info;
typedef cl_uint  cl_gl_context_info;

typedef struct _cl_platform_id   *cl_platform_id;
typedef struct _cl_device_id     *cl_device_id;
typedef struct _cl_context       *cl_context;
typedef struct _cl_command_queue *cl_command_queue;
typedef struct _cl_mem           *cl_mem;
typedef struct _cl_program       *cl_program;
typedef struct _cl_kernel        *cl_kernel;
typedef struct _cl_event         *cl_event;
typedef struct _cl_sampler       *cl_sampler;
typedef struct __GLsync          *cl_GLsync;

struct cl_image_format {
    cl_channel_order image_channel_order;
    cl_channel_type  image_channel_data_type;
};
static_assert(sizeof(cl_image_format) == 8, "cl_image_format ABI size");

struct cl_image_desc {
    cl_mem_object_type image_type;
    size_t             image_width;
    size_t             image_height;
    size_t             image_depth;
    size_t             image_array_size;
    size_t             image_row_pitch;
    size_t             image_slice_pitch;
    cl_uint            num_mip_levels;
    cl_uint            num_samples;
    union {
        cl_mem buffer;
        cl_mem mem_object;
    };
};
static_assert(sizeof(cl_image_desc) == (TT_64 ? 72 : 40), "cl_image_desc ABI size");

/* ---- OpenCL status & info constants ---- */

constexpr cl_int CL_SUCCESS                  = 0;
constexpr cl_int CL_DEVICE_NOT_FOUND         = -1;
constexpr cl_int CL_OUT_OF_HOST_MEMORY       = -6;
constexpr cl_int CL_INVALID_VALUE            = -30;
constexpr cl_int CL_INVALID_PLATFORM         = -32;
constexpr cl_int CL_INVALID_DEVICE           = -33;
constexpr cl_int CL_INVALID_CONTEXT          = -34;
constexpr cl_int CL_INVALID_QUEUE_PROPERTIES = -35;
constexpr cl_int CL_INVALID_COMMAND_QUEUE    = -36;
constexpr cl_int CL_INVALID_HOST_PTR         = -37;
constexpr cl_int CL_INVALID_MEM_OBJECT       = -38;
constexpr cl_mem_flags CL_MEM_READ_ONLY      = (1ULL << 2);
constexpr cl_mem_flags CL_MEM_USE_HOST_PTR   = (1ULL << 3);
constexpr cl_mem_flags CL_MEM_COPY_HOST_PTR  = (1ULL << 5);
constexpr cl_int CL_INVALID_SAMPLER          = -41;
constexpr cl_int CL_INVALID_PROGRAM          = -44;
constexpr cl_int CL_INVALID_KERNEL           = -48;
constexpr cl_int CL_INVALID_EVENT_WAIT_LIST  = -57;
constexpr cl_int CL_INVALID_EVENT            = -58;
constexpr cl_int CL_INVALID_OPERATION        = -59;
constexpr cl_int CL_INVALID_PROPERTY         = -64;
constexpr cl_int CL_PLATFORM_NOT_FOUND_KHR   = -1001;

constexpr cl_platform_info CL_PLATFORM_EXTENSIONS              = 0x0904u;
constexpr cl_platform_info CL_PLATFORM_EXTENSIONS_WITH_VERSION = 0x0907u;
constexpr cl_device_info   CL_DEVICE_EXTENSIONS                = 0x1030u;
constexpr cl_device_info   CL_DEVICE_EXTENSIONS_WITH_VERSION   = 0x1060u;

constexpr cl_context_properties CL_CONTEXT_PLATFORM = 0x1084;

constexpr cl_device_partition_property CL_DEVICE_PARTITION_EQUALLY            = 0x1086;
constexpr cl_device_partition_property CL_DEVICE_PARTITION_BY_COUNTS          = 0x1087;
constexpr cl_device_partition_property CL_DEVICE_PARTITION_BY_AFFINITY_DOMAIN = 0x1088;

constexpr cl_device_partition_property_ext CL_DEVICE_PARTITION_EQUALLY_EXT            = 0x4050ULL;
constexpr cl_device_partition_property_ext CL_DEVICE_PARTITION_BY_COUNTS_EXT          = 0x4051ULL;
constexpr cl_device_partition_property_ext CL_DEVICE_PARTITION_BY_NAMES_EXT           = 0x4052ULL;
constexpr cl_device_partition_property_ext CL_DEVICE_PARTITION_BY_AFFINITY_DOMAIN_EXT = 0x4053ULL;
constexpr cl_device_partition_property_ext CL_PARTITION_BY_NAMES_LIST_END_EXT         = (cl_device_partition_property_ext)(-1LL);

struct cl_name_version {
    cl_uint version;
    char    name[64];
};
static_assert(sizeof(cl_name_version) == 68, "cl_name_version ABI size");

/* Windows callback typedefs (WINAPI / __stdcall on i386, MS x64 ABI on x86_64) */
typedef void (WINAPI *win_cl_context_notify_fn)(const char *, const void *, size_t, void *);
typedef void (WINAPI *win_cl_program_notify_fn)(cl_program, void *);
typedef void (WINAPI *win_cl_mem_dtor_fn)(cl_mem, void *);
typedef void (WINAPI *win_cl_event_cb_fn)(cl_event, cl_int, void *);
typedef void (WINAPI *win_cl_native_kernel_fn)(void *);
typedef void (WINAPI *win_cl_ctx_dtor_fn)(cl_context, void *);
typedef void (WINAPI *win_cl_svm_free_fn)(cl_command_queue, cl_uint, void *[], void *);

/* Host SysV callback typedefs */
typedef void (*host_cl_context_notify_fn)(const char *, const void *, size_t, void *);
typedef void (*host_cl_program_notify_fn)(cl_program, void *);
typedef void (*host_cl_mem_dtor_fn)(cl_mem, void *);
typedef void (*host_cl_event_cb_fn)(cl_event, cl_int, void *);
typedef void (*host_cl_native_kernel_fn)(void *);
typedef void (*host_cl_ctx_dtor_fn)(cl_context, void *);
typedef void (*host_cl_svm_free_fn)(cl_command_queue, cl_uint, void *[], void *);

/* ---- Guest pointer & handle safety helpers ---- */

static inline bool set_err_safe(cl_int *errcode_ret, cl_int err)
{
    if (!errcode_ret) return true;
    return tt_poke_copy(errcode_ret, &err, sizeof(cl_int));
}

static inline bool probe_out_err(cl_int *errcode_ret)
{
    return !errcode_ret || tt_probe_write_obj(errcode_ret);
}

/* Every valid Khronos ICD dispatchable object begins with a dispatch table pointer. */
static inline bool valid_cl_obj(const void *obj)
{
    return obj && tt_mem_readable(obj, sizeof(void *));
}

static inline bool probe_info_out(size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (param_value && param_value_size > 0 && !tt_mem_writable(param_value, param_value_size))
        return false;
    if (param_value_size_ret && !tt_probe_write_obj(param_value_size_ret))
        return false;
    return true;
}

static inline bool probe_wait_list(cl_uint num_events, const cl_event *wait_list, cl_event *out_event)
{
    if (num_events > 0 && !wait_list) return false;
    if (num_events == 0 && wait_list) return false;
    if (num_events > 0) {
        if (!tt_probe_read_array(wait_list, num_events, sizeof(cl_event))) return false;
        for (cl_uint i = 0; i < num_events; i++) {
            cl_event ev = nullptr;
            if (!tt_peek_copy(&ev, wait_list + i, sizeof(ev)) || !valid_cl_obj(ev)) return false;
        }
    }
    if (out_event && !tt_mem_writable(out_event, sizeof(cl_event))) return false;
    return true;
}

template <typename T>
static bool probe_obj_array(const T *arr, cl_uint count)
{
    if (count == 0) return true;
    if (!tt_probe_read_array(arr, count, sizeof(T))) return false;
    for (cl_uint i = 0; i < count; i++) {
        T obj = nullptr;
        if (!tt_peek_copy(&obj, arr + i, sizeof(obj)) || !valid_cl_obj(obj)) return false;
    }
    return true;
}

template <typename T>
static bool peek_elem(const T *base, size_t idx, T *out)
{
    size_t off = 0;
    uintptr_t addr = 0;
    if (!base || !tt::checked_mul(idx, sizeof(T), &off) ||
        __builtin_add_overflow((uintptr_t)base, off, &addr) || !addr)
        return false;
    return tt_peek_copy(out, (const void *)addr, sizeof(T));
}

template <typename T>
static bool probe_zero_term_pairs(const T *props)
{
    if (!props) return true;
    for (size_t i = 0;; i += 2) {
        T key = 0, val = 0;
        if (!peek_elem(props, i, &key)) return false;
        if (key == 0) return true;
        if (!peek_elem(props, i + 1, &val)) return false;
    }
}

static bool is_unsupported_interop_ctx_prop(cl_context_properties key)
{
    /* Reject unbridged GL/WGL/EGL/GLX/CGL, D3D9/10/11, DXVA, VA-API, and terminate keys
     * so Windows HGLRC/HDC/ID3D* handles never reach a Linux ICD untranslated. */
    if (key >= 0x2008 && key <= 0x200C) return true; /* GL/EGL/GLX/WGL/CGL sharing */
    if (key >= 0x2023 && key <= 0x2025) return true; /* DX9/DXVA sharing */
    if (key == 0x2032) return true;                  /* CL_CONTEXT_TERMINATE_KHR */
    if (key >= 0x4010 && key <= 0x402F) return true; /* D3D10/D3D11/NV/INTEL sharing */
    if (key >= 0x4094 && key <= 0x4099) return true; /* VA-API sharing */
    if (key == 0x10000000) return true;              /* APPLE CGL sharegroup */
    return false;
}

static WINAPI __attribute__((no_stack_protector)) cl_int validate_context_properties(const cl_context_properties *props)
{
    if (!props) return CL_SUCCESS;
    for (size_t i = 0;; i += 2) {
        cl_context_properties key = 0, val = 0;
        if (!peek_elem(props, i, &key)) return CL_INVALID_PROPERTY;
        if (key == 0) return CL_SUCCESS;
        if (!peek_elem(props, i + 1, &val)) return CL_INVALID_PROPERTY;
        if (is_unsupported_interop_ctx_prop(key))
            return CL_INVALID_PROPERTY;
        if (key == CL_CONTEXT_PLATFORM && val != 0 && !valid_cl_obj((const void *)(uintptr_t)val))
            return CL_INVALID_PLATFORM;
    }
}

static bool is_unsupported_mem_prop(cl_properties key)
{
    /* External memory / Win32 / D3D11 / D3D12 / DMA-BUF / ARM / QCOM import keys */
    if (key >= 0x2050ULL && key <= 0x206FULL) return true;
    if (key >= 0x40A0ULL && key <= 0x40BFULL) return true;
    return false;
}

template <typename T>
static cl_int validate_object_properties(const T *props)
{
    if (!props) return CL_SUCCESS;
    for (size_t i = 0;; i += 2) {
        T key = 0, val = 0;
        if (!peek_elem(props, i, &key)) return CL_INVALID_PROPERTY;
        if (key == 0) return CL_SUCCESS;
        if (!peek_elem(props, i + 1, &val)) return CL_INVALID_PROPERTY;
        uint64_t ukey = (uint64_t)key;
        if ((ukey >= 0x2008ULL && ukey <= 0x200CULL) ||
            is_unsupported_mem_prop(ukey) ||
            (ukey >= 0x4010ULL && ukey <= 0x402FULL) ||
            (ukey >= 0x4094ULL && ukey <= 0x4099ULL))
            return CL_INVALID_PROPERTY;
    }
}

static bool probe_partition_props(const cl_device_partition_property *props)
{
    if (!props) return false;
    size_t i = 0;
    for (;;) {
        cl_device_partition_property key = 0;
        if (!peek_elem(props, i, &key)) return false;
        i++;
        if (key == 0) return true;
        if (key == CL_DEVICE_PARTITION_EQUALLY || key == CL_DEVICE_PARTITION_BY_AFFINITY_DOMAIN) {
            cl_device_partition_property v = 0;
            if (!peek_elem(props, i, &v)) return false;
            i++;
        } else if (key == CL_DEVICE_PARTITION_BY_COUNTS) {
            for (;;) {
                cl_device_partition_property cnt = 0;
                if (!peek_elem(props, i, &cnt)) return false;
                i++;
                if (cnt == 0) break; /* CL_DEVICE_PARTITION_BY_COUNTS_LIST_END */
            }
        } else {
            /* Unknown property key: still require at least one following slot or terminator. */
            cl_device_partition_property v = 0;
            if (!peek_elem(props, i, &v)) return false;
            i++;
        }
    }
}

static bool probe_partition_props_ext(const cl_device_partition_property_ext *props)
{
    if (!props) return false;
    size_t i = 0;
    for (;;) {
        cl_device_partition_property_ext key = 0;
        if (!peek_elem(props, i, &key)) return false;
        i++;
        if (key == 0) return true; /* CL_PROPERTIES_LIST_END_EXT */
        if (key == CL_DEVICE_PARTITION_EQUALLY_EXT || key == CL_DEVICE_PARTITION_BY_AFFINITY_DOMAIN_EXT) {
            cl_device_partition_property_ext v = 0;
            if (!peek_elem(props, i, &v)) return false;
            i++;
        } else if (key == CL_DEVICE_PARTITION_BY_COUNTS_EXT) {
            for (;;) {
                cl_device_partition_property_ext cnt = 0;
                if (!peek_elem(props, i, &cnt)) return false;
                i++;
                if (cnt == 0) break; /* CL_PARTITION_BY_COUNTS_LIST_END_EXT */
            }
        } else if (key == CL_DEVICE_PARTITION_BY_NAMES_EXT) {
            for (;;) {
                cl_device_partition_property_ext name = 0;
                if (!peek_elem(props, i, &name)) return false;
                i++;
                if (name == CL_PARTITION_BY_NAMES_LIST_END_EXT) break;
            }
        } else {
            cl_device_partition_property_ext v = 0;
            if (!peek_elem(props, i, &v)) return false;
            i++;
        }
    }
}

/* Wine-parity blocklist of unbridged / OS-specific / raw-callback / sharing extensions. */
static bool extension_is_supported(const char *name, size_t len)
{
    static const char *const unsupported[] = {
        "cl_apple_contextloggingfunctions",
        "cl_apple_setmemobjectdestructor",
        "cl_arm_import_memory",
        "cl_arm_shared_virtual_memory",
        "cl_ext_device_fission",
        "cl_ext_migrate_memobject",
        "cl_img_generate_mipmap",
        "cl_img_use_gralloc_ptr",
        "cl_intel_accelerator",
        "cl_intel_create_buffer_with_properties",
        "cl_intel_d3d11_nv12_media_sharing",
        "cl_intel_dx9_media_sharing",
        "cl_intel_sharing_format_query",
        "cl_intel_unified_shared_memory",
        "cl_intel_va_api_media_sharing",
        "cl_khr_create_command_queue",
        "cl_khr_d3d10_sharing",
        "cl_khr_d3d11_sharing",
        "cl_khr_dx9_media_sharing",
        "cl_khr_egl_event",
        "cl_khr_egl_image",
        "cl_khr_external_memory",
        "cl_khr_external_memory_dma_buf",
        "cl_khr_external_memory_opaque_fd",
        "cl_khr_external_memory_win32",
        "cl_khr_external_semaphore",
        "cl_khr_external_semaphore_opaque_fd",
        "cl_khr_external_semaphore_sync_fd",
        "cl_khr_external_semaphore_win32",
        "cl_khr_gl_depth_images",
        "cl_khr_gl_event",
        "cl_khr_gl_msaa_sharing",
        "cl_khr_gl_sharing",
        "cl_khr_icd",
        "cl_khr_il_program",
        "cl_khr_subgroups",
        "cl_khr_terminate_context",
        "cl_loader_layers",
        "cl_nv_d3d10_sharing",
        "cl_nv_d3d11_sharing",
        "cl_nv_d3d9_sharing",
        "cl_qcom_ext_host_ptr",
    };
    if (len == 0) return false;
    for (const char *u : unsupported) {
        if (strlen(u) == len && strncasecmp(name, u, len) == 0)
            return false;
    }
    return true;
}

static cl_int filter_extension_string(const char *host_exts, size_t param_value_size,
                                      void *param_value, size_t *param_value_size_ret)
{
    std::string out;
    const char *p = host_exts;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ' ') end++;
        size_t len = (size_t)(end - p);
        if (extension_is_supported(p, len)) {
            size_t add = len + (!out.empty() ? 1u : 0u), need_cap = 0;
            if (__builtin_add_overflow(out.size(), add, &need_cap) || !tt::try_str_reserve(out, need_cap))
                return CL_OUT_OF_HOST_MEMORY;
            if (!out.empty()) out.push_back(' ');
            out.append(p, len);
        }
        p = end;
    }
    size_t need = out.size() + 1;
    if (param_value_size_ret && !tt_poke_copy(param_value_size_ret, &need, sizeof(need))) return CL_INVALID_VALUE;
    if (!param_value) return CL_SUCCESS;
    if (param_value_size < need) return CL_INVALID_VALUE;
    return tt_poke_copy(param_value, out.c_str(), need) ? CL_SUCCESS : CL_INVALID_VALUE;
}

static cl_int filter_extensions_with_version(const cl_name_version *raw, size_t count,
                                             size_t param_value_size, void *param_value,
                                             size_t *param_value_size_ret)
{
    std::vector<cl_name_version> kept;
    if (count && !tt::try_vec_grow(kept, count))
        return CL_OUT_OF_HOST_MEMORY;
    for (size_t i = 0; i < count; i++) {
        size_t nlen = strnlen(raw[i].name, sizeof(raw[i].name));
        if (extension_is_supported(raw[i].name, nlen))
            kept.push_back(raw[i]);
    }
    size_t need = 0;
    if (__builtin_mul_overflow(kept.size(), sizeof(cl_name_version), &need))
        return CL_OUT_OF_HOST_MEMORY;
    if (param_value_size_ret && !tt_poke_copy(param_value_size_ret, &need, sizeof(need))) return CL_INVALID_VALUE;
    if (!param_value) return CL_SUCCESS;
    if (param_value_size < need) return CL_INVALID_VALUE;
    if (need > 0 && !tt_poke_copy(param_value, kept.data(), need)) return CL_INVALID_VALUE;
    return CL_SUCCESS;
}

static bool probe_cstr(const char *s)
{
    return s && tt_peek_len(s, nullptr);
}

/* ---- Host libOpenCL.so.1 lazy loader ---- */

template <typename Fn>
struct AtomicFn {
    std::atomic<Fn> ptr{nullptr};
    Fn load() const noexcept { return ptr.load(std::memory_order_acquire); }
    void store(Fn f) noexcept { ptr.store(f, std::memory_order_release); }
    operator Fn() const noexcept { return load(); }
    explicit operator bool() const noexcept { return load() != nullptr; }
    static void *load_raw(void *self) noexcept
    {
        return (void *)static_cast<AtomicFn<Fn> *>(self)->load();
    }
    static void bind_raw(void *self, void *fn) noexcept
    {
        if (!fn) return;
        Fn expected = nullptr;
        static_cast<AtomicFn<Fn> *>(self)->ptr.compare_exchange_strong(
            expected, (Fn)fn, std::memory_order_release, std::memory_order_relaxed);
    }
};

pthread_once_t cl_init_once = PTHREAD_ONCE_INIT;
void *cl_lib = nullptr;

#define CL_HOST_SYM(ret, name, args) typedef ret (*pfn_##name) args; AtomicFn<pfn_##name> host_##name;

CL_HOST_SYM(cl_int, clGetPlatformIDs, (cl_uint, cl_platform_id *, cl_uint *))
CL_HOST_SYM(cl_int, clGetPlatformInfo, (cl_platform_id, cl_platform_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetDeviceIDs, (cl_platform_id, cl_device_type, cl_uint, cl_device_id *, cl_uint *))
CL_HOST_SYM(cl_int, clGetDeviceInfo, (cl_device_id, cl_device_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clCreateSubDevices, (cl_device_id, const cl_device_partition_property *, cl_uint, cl_device_id *, cl_uint *))
CL_HOST_SYM(cl_int, clRetainDevice, (cl_device_id))
CL_HOST_SYM(cl_int, clReleaseDevice, (cl_device_id))
CL_HOST_SYM(cl_int, clSetDefaultDeviceCommandQueue, (cl_context, cl_device_id, cl_command_queue))
CL_HOST_SYM(cl_int, clGetDeviceAndHostTimer, (cl_device_id, cl_ulong *, cl_ulong *))
CL_HOST_SYM(cl_int, clGetHostTimer, (cl_device_id, cl_ulong *))

CL_HOST_SYM(cl_context, clCreateContext, (const cl_context_properties *, cl_uint, const cl_device_id *, host_cl_context_notify_fn, void *, cl_int *))
CL_HOST_SYM(cl_context, clCreateContextFromType, (const cl_context_properties *, cl_device_type, host_cl_context_notify_fn, void *, cl_int *))
CL_HOST_SYM(cl_int, clRetainContext, (cl_context))
CL_HOST_SYM(cl_int, clReleaseContext, (cl_context))
CL_HOST_SYM(cl_int, clGetContextInfo, (cl_context, cl_context_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clSetContextDestructorCallback, (cl_context, host_cl_ctx_dtor_fn, void *))

CL_HOST_SYM(cl_command_queue, clCreateCommandQueue, (cl_context, cl_device_id, cl_command_queue_properties, cl_int *))
CL_HOST_SYM(cl_command_queue, clCreateCommandQueueWithProperties, (cl_context, cl_device_id, const cl_queue_properties *, cl_int *))
CL_HOST_SYM(cl_int, clRetainCommandQueue, (cl_command_queue))
CL_HOST_SYM(cl_int, clReleaseCommandQueue, (cl_command_queue))
CL_HOST_SYM(cl_int, clGetCommandQueueInfo, (cl_command_queue, cl_command_queue_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clSetCommandQueueProperty, (cl_command_queue, cl_command_queue_properties, cl_bool, cl_command_queue_properties *))

CL_HOST_SYM(cl_mem, clCreateBuffer, (cl_context, cl_mem_flags, size_t, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateBufferWithProperties, (cl_context, const cl_mem_properties *, cl_mem_flags, size_t, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateSubBuffer, (cl_mem, cl_mem_flags, cl_buffer_create_type, const void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateImage, (cl_context, cl_mem_flags, const cl_image_format *, const cl_image_desc *, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateImageWithProperties, (cl_context, const cl_mem_properties *, cl_mem_flags, const cl_image_format *, const cl_image_desc *, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateImage2D, (cl_context, cl_mem_flags, const cl_image_format *, size_t, size_t, size_t, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreateImage3D, (cl_context, cl_mem_flags, const cl_image_format *, size_t, size_t, size_t, size_t, size_t, void *, cl_int *))
CL_HOST_SYM(cl_mem, clCreatePipe, (cl_context, cl_mem_flags, cl_uint, cl_uint, const cl_pipe_properties *, cl_int *))
CL_HOST_SYM(cl_int, clRetainMemObject, (cl_mem))
CL_HOST_SYM(cl_int, clReleaseMemObject, (cl_mem))
CL_HOST_SYM(cl_int, clGetSupportedImageFormats, (cl_context, cl_mem_flags, cl_mem_object_type, cl_uint, cl_image_format *, cl_uint *))
CL_HOST_SYM(cl_int, clGetMemObjectInfo, (cl_mem, cl_mem_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetImageInfo, (cl_mem, cl_image_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetPipeInfo, (cl_mem, cl_pipe_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clSetMemObjectDestructorCallback, (cl_mem, host_cl_mem_dtor_fn, void *))

CL_HOST_SYM(void *, clSVMAlloc, (cl_context, cl_svm_mem_flags, size_t, cl_uint))
CL_HOST_SYM(void, clSVMFree, (cl_context, void *))

CL_HOST_SYM(cl_sampler, clCreateSampler, (cl_context, cl_bool, cl_addressing_mode, cl_filter_mode, cl_int *))
CL_HOST_SYM(cl_sampler, clCreateSamplerWithProperties, (cl_context, const cl_sampler_properties *, cl_int *))
CL_HOST_SYM(cl_int, clRetainSampler, (cl_sampler))
CL_HOST_SYM(cl_int, clReleaseSampler, (cl_sampler))
CL_HOST_SYM(cl_int, clGetSamplerInfo, (cl_sampler, cl_sampler_info, size_t, void *, size_t *))

CL_HOST_SYM(cl_program, clCreateProgramWithSource, (cl_context, cl_uint, const char **, const size_t *, cl_int *))
CL_HOST_SYM(cl_program, clCreateProgramWithBinary, (cl_context, cl_uint, const cl_device_id *, const size_t *, const unsigned char **, cl_int *, cl_int *))
CL_HOST_SYM(cl_program, clCreateProgramWithBuiltInKernels, (cl_context, cl_uint, const cl_device_id *, const char *, cl_int *))
CL_HOST_SYM(cl_program, clCreateProgramWithIL, (cl_context, const void *, size_t, cl_int *))
CL_HOST_SYM(cl_int, clRetainProgram, (cl_program))
CL_HOST_SYM(cl_int, clReleaseProgram, (cl_program))
CL_HOST_SYM(cl_int, clBuildProgram, (cl_program, cl_uint, const cl_device_id *, const char *, host_cl_program_notify_fn, void *))
CL_HOST_SYM(cl_int, clCompileProgram, (cl_program, cl_uint, const cl_device_id *, const char *, cl_uint, const cl_program *, const char **, host_cl_program_notify_fn, void *))
CL_HOST_SYM(cl_program, clLinkProgram, (cl_context, cl_uint, const cl_device_id *, const char *, cl_uint, const cl_program *, host_cl_program_notify_fn, void *, cl_int *))
CL_HOST_SYM(cl_int, clSetProgramReleaseCallback, (cl_program, host_cl_program_notify_fn, void *))
CL_HOST_SYM(cl_int, clSetProgramSpecializationConstant, (cl_program, cl_uint, size_t, const void *))
CL_HOST_SYM(cl_int, clUnloadCompiler, (void))
CL_HOST_SYM(cl_int, clUnloadPlatformCompiler, (cl_platform_id))
CL_HOST_SYM(cl_int, clGetProgramInfo, (cl_program, cl_program_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetProgramBuildInfo, (cl_program, cl_device_id, cl_program_build_info, size_t, void *, size_t *))

CL_HOST_SYM(cl_kernel, clCreateKernel, (cl_program, const char *, cl_int *))
CL_HOST_SYM(cl_int, clCreateKernelsInProgram, (cl_program, cl_uint, cl_kernel *, cl_uint *))
CL_HOST_SYM(cl_kernel, clCloneKernel, (cl_kernel, cl_int *))
CL_HOST_SYM(cl_int, clRetainKernel, (cl_kernel))
CL_HOST_SYM(cl_int, clReleaseKernel, (cl_kernel))
CL_HOST_SYM(cl_int, clSetKernelArg, (cl_kernel, cl_uint, size_t, const void *))
CL_HOST_SYM(cl_int, clSetKernelArgSVMPointer, (cl_kernel, cl_uint, const void *))
CL_HOST_SYM(cl_int, clSetKernelExecInfo, (cl_kernel, cl_kernel_exec_info, size_t, const void *))
CL_HOST_SYM(cl_int, clGetKernelInfo, (cl_kernel, cl_kernel_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetKernelArgInfo, (cl_kernel, cl_uint, cl_kernel_arg_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetKernelWorkGroupInfo, (cl_kernel, cl_device_id, cl_kernel_work_group_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clGetKernelSubGroupInfo, (cl_kernel, cl_device_id, cl_kernel_sub_group_info, size_t, const void *, size_t, void *, size_t *))

CL_HOST_SYM(cl_int, clWaitForEvents, (cl_uint, const cl_event *))
CL_HOST_SYM(cl_int, clGetEventInfo, (cl_event, cl_event_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_event, clCreateUserEvent, (cl_context, cl_int *))
CL_HOST_SYM(cl_int, clRetainEvent, (cl_event))
CL_HOST_SYM(cl_int, clReleaseEvent, (cl_event))
CL_HOST_SYM(cl_int, clSetUserEventStatus, (cl_event, cl_int))
CL_HOST_SYM(cl_int, clSetEventCallback, (cl_event, cl_int, host_cl_event_cb_fn, void *))
CL_HOST_SYM(cl_int, clGetEventProfilingInfo, (cl_event, cl_profiling_info, size_t, void *, size_t *))

CL_HOST_SYM(cl_int, clFlush, (cl_command_queue))
CL_HOST_SYM(cl_int, clFinish, (cl_command_queue))
CL_HOST_SYM(cl_int, clEnqueueReadBuffer, (cl_command_queue, cl_mem, cl_bool, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueReadBufferRect, (cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, const size_t *, size_t, size_t, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueWriteBuffer, (cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueWriteBufferRect, (cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, const size_t *, size_t, size_t, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueFillBuffer, (cl_command_queue, cl_mem, const void *, size_t, size_t, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueCopyBuffer, (cl_command_queue, cl_mem, cl_mem, size_t, size_t, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueCopyBufferRect, (cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, const size_t *, size_t, size_t, size_t, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueReadImage, (cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueWriteImage, (cl_command_queue, cl_mem, cl_bool, const size_t *, const size_t *, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueFillImage, (cl_command_queue, cl_mem, const void *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueCopyImage, (cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueCopyImageToBuffer, (cl_command_queue, cl_mem, cl_mem, const size_t *, const size_t *, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueCopyBufferToImage, (cl_command_queue, cl_mem, cl_mem, size_t, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(void *, clEnqueueMapBuffer, (cl_command_queue, cl_mem, cl_bool, cl_map_flags, size_t, size_t, cl_uint, const cl_event *, cl_event *, cl_int *))
CL_HOST_SYM(void *, clEnqueueMapImage, (cl_command_queue, cl_mem, cl_bool, cl_map_flags, const size_t *, const size_t *, size_t *, size_t *, cl_uint, const cl_event *, cl_event *, cl_int *))
CL_HOST_SYM(cl_int, clEnqueueUnmapMemObject, (cl_command_queue, cl_mem, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueMigrateMemObjects, (cl_command_queue, cl_uint, const cl_mem *, cl_mem_migration_flags, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueNDRangeKernel, (cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueTask, (cl_command_queue, cl_kernel, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueNativeKernel, (cl_command_queue, host_cl_native_kernel_fn, void *, size_t, cl_uint, const cl_mem *, const void **, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueMarker, (cl_command_queue, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueMarkerWithWaitList, (cl_command_queue, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueWaitForEvents, (cl_command_queue, cl_uint, const cl_event *))
CL_HOST_SYM(cl_int, clEnqueueBarrier, (cl_command_queue))
CL_HOST_SYM(cl_int, clEnqueueBarrierWithWaitList, (cl_command_queue, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMFree, (cl_command_queue, cl_uint, void *[], host_cl_svm_free_fn, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMMemcpy, (cl_command_queue, cl_bool, void *, const void *, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMMemFill, (cl_command_queue, void *, const void *, size_t, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMMap, (cl_command_queue, cl_bool, cl_map_flags, void *, size_t, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMUnmap, (cl_command_queue, void *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueSVMMigrateMem, (cl_command_queue, cl_uint, const void **, const size_t *, cl_mem_migration_flags, cl_uint, const cl_event *, cl_event *))

CL_HOST_SYM(void *, clGetExtensionFunctionAddress, (const char *))
CL_HOST_SYM(void *, clGetExtensionFunctionAddressForPlatform, (cl_platform_id, const char *))

/* GL interop & KHR/EXT extension host symbols */
CL_HOST_SYM(cl_mem, clCreateFromGLBuffer, (cl_context, cl_mem_flags, cl_GLuint, cl_int *))
CL_HOST_SYM(cl_mem, clCreateFromGLRenderbuffer, (cl_context, cl_mem_flags, cl_GLuint, cl_int *))
CL_HOST_SYM(cl_mem, clCreateFromGLTexture, (cl_context, cl_mem_flags, cl_GLenum, cl_GLint, cl_GLuint, cl_int *))
CL_HOST_SYM(cl_mem, clCreateFromGLTexture2D, (cl_context, cl_mem_flags, cl_GLenum, cl_GLint, cl_GLuint, cl_int *))
CL_HOST_SYM(cl_mem, clCreateFromGLTexture3D, (cl_context, cl_mem_flags, cl_GLenum, cl_GLint, cl_GLuint, cl_int *))
CL_HOST_SYM(cl_int, clGetGLObjectInfo, (cl_mem, cl_gl_object_type *, cl_GLuint *))
CL_HOST_SYM(cl_int, clGetGLTextureInfo, (cl_mem, cl_gl_texture_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_int, clEnqueueAcquireGLObjects, (cl_command_queue, cl_uint, const cl_mem *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clEnqueueReleaseGLObjects, (cl_command_queue, cl_uint, const cl_mem *, cl_uint, const cl_event *, cl_event *))
CL_HOST_SYM(cl_int, clGetGLContextInfoKHR, (const cl_context_properties *, cl_gl_context_info, size_t, void *, size_t *))
CL_HOST_SYM(cl_event, clCreateEventFromGLsyncKHR, (cl_context, cl_GLsync, cl_int *))
CL_HOST_SYM(cl_int, clCreateSubDevicesEXT, (cl_device_id, const cl_device_partition_property_ext *, cl_uint, cl_device_id *, cl_uint *))
CL_HOST_SYM(cl_int, clRetainDeviceEXT, (cl_device_id))
CL_HOST_SYM(cl_int, clReleaseDeviceEXT, (cl_device_id))
CL_HOST_SYM(cl_int, clGetKernelSubGroupInfoKHR, (cl_kernel, cl_device_id, cl_kernel_sub_group_info, size_t, const void *, size_t, void *, size_t *))

#undef CL_HOST_SYM

static void cl_load_host_impl(void)
{
    tt_set_driver_exe_name();
    cl_lib = dlopen("libOpenCL.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!cl_lib) cl_lib = dlopen("libOpenCL.so", RTLD_LAZY | RTLD_LOCAL);
    if (!cl_lib) {
        TT_TRACE("opencl: host libOpenCL.so.1 not available (%s)\n", dlerror());
        return;
    }
    tt_nostop_refresh();

#define LOAD_CL(name) host_##name.store((pfn_##name)dlsym(cl_lib, #name))
    LOAD_CL(clGetPlatformIDs);
    LOAD_CL(clGetPlatformInfo);
    LOAD_CL(clGetDeviceIDs);
    LOAD_CL(clGetDeviceInfo);
    LOAD_CL(clCreateSubDevices);
    LOAD_CL(clRetainDevice);
    LOAD_CL(clReleaseDevice);
    LOAD_CL(clSetDefaultDeviceCommandQueue);
    LOAD_CL(clGetDeviceAndHostTimer);
    LOAD_CL(clGetHostTimer);
    LOAD_CL(clCreateContext);
    LOAD_CL(clCreateContextFromType);
    LOAD_CL(clRetainContext);
    LOAD_CL(clReleaseContext);
    LOAD_CL(clGetContextInfo);
    LOAD_CL(clSetContextDestructorCallback);
    LOAD_CL(clCreateCommandQueue);
    LOAD_CL(clCreateCommandQueueWithProperties);
    LOAD_CL(clRetainCommandQueue);
    LOAD_CL(clReleaseCommandQueue);
    LOAD_CL(clGetCommandQueueInfo);
    LOAD_CL(clSetCommandQueueProperty);
    LOAD_CL(clCreateBuffer);
    LOAD_CL(clCreateBufferWithProperties);
    LOAD_CL(clCreateSubBuffer);
    LOAD_CL(clCreateImage);
    LOAD_CL(clCreateImageWithProperties);
    LOAD_CL(clCreateImage2D);
    LOAD_CL(clCreateImage3D);
    LOAD_CL(clCreatePipe);
    LOAD_CL(clRetainMemObject);
    LOAD_CL(clReleaseMemObject);
    LOAD_CL(clGetSupportedImageFormats);
    LOAD_CL(clGetMemObjectInfo);
    LOAD_CL(clGetImageInfo);
    LOAD_CL(clGetPipeInfo);
    LOAD_CL(clSetMemObjectDestructorCallback);
    LOAD_CL(clSVMAlloc);
    LOAD_CL(clSVMFree);
    LOAD_CL(clCreateSampler);
    LOAD_CL(clCreateSamplerWithProperties);
    LOAD_CL(clRetainSampler);
    LOAD_CL(clReleaseSampler);
    LOAD_CL(clGetSamplerInfo);
    LOAD_CL(clCreateProgramWithSource);
    LOAD_CL(clCreateProgramWithBinary);
    LOAD_CL(clCreateProgramWithBuiltInKernels);
    LOAD_CL(clCreateProgramWithIL);
    LOAD_CL(clRetainProgram);
    LOAD_CL(clReleaseProgram);
    LOAD_CL(clBuildProgram);
    LOAD_CL(clCompileProgram);
    LOAD_CL(clLinkProgram);
    LOAD_CL(clSetProgramReleaseCallback);
    LOAD_CL(clSetProgramSpecializationConstant);
    LOAD_CL(clUnloadCompiler);
    LOAD_CL(clUnloadPlatformCompiler);
    LOAD_CL(clGetProgramInfo);
    LOAD_CL(clGetProgramBuildInfo);
    LOAD_CL(clCreateKernel);
    LOAD_CL(clCreateKernelsInProgram);
    LOAD_CL(clCloneKernel);
    LOAD_CL(clRetainKernel);
    LOAD_CL(clReleaseKernel);
    LOAD_CL(clSetKernelArg);
    LOAD_CL(clSetKernelArgSVMPointer);
    LOAD_CL(clSetKernelExecInfo);
    LOAD_CL(clGetKernelInfo);
    LOAD_CL(clGetKernelArgInfo);
    LOAD_CL(clGetKernelWorkGroupInfo);
    LOAD_CL(clGetKernelSubGroupInfo);
    LOAD_CL(clWaitForEvents);
    LOAD_CL(clGetEventInfo);
    LOAD_CL(clCreateUserEvent);
    LOAD_CL(clRetainEvent);
    LOAD_CL(clReleaseEvent);
    LOAD_CL(clSetUserEventStatus);
    LOAD_CL(clSetEventCallback);
    LOAD_CL(clGetEventProfilingInfo);
    LOAD_CL(clFlush);
    LOAD_CL(clFinish);
    LOAD_CL(clEnqueueReadBuffer);
    LOAD_CL(clEnqueueReadBufferRect);
    LOAD_CL(clEnqueueWriteBuffer);
    LOAD_CL(clEnqueueWriteBufferRect);
    LOAD_CL(clEnqueueFillBuffer);
    LOAD_CL(clEnqueueCopyBuffer);
    LOAD_CL(clEnqueueCopyBufferRect);
    LOAD_CL(clEnqueueReadImage);
    LOAD_CL(clEnqueueWriteImage);
    LOAD_CL(clEnqueueFillImage);
    LOAD_CL(clEnqueueCopyImage);
    LOAD_CL(clEnqueueCopyImageToBuffer);
    LOAD_CL(clEnqueueCopyBufferToImage);
    LOAD_CL(clEnqueueMapBuffer);
    LOAD_CL(clEnqueueMapImage);
    LOAD_CL(clEnqueueUnmapMemObject);
    LOAD_CL(clEnqueueMigrateMemObjects);
    LOAD_CL(clEnqueueNDRangeKernel);
    LOAD_CL(clEnqueueTask);
    LOAD_CL(clEnqueueNativeKernel);
    LOAD_CL(clEnqueueMarker);
    LOAD_CL(clEnqueueMarkerWithWaitList);
    LOAD_CL(clEnqueueWaitForEvents);
    LOAD_CL(clEnqueueBarrier);
    LOAD_CL(clEnqueueBarrierWithWaitList);
    LOAD_CL(clEnqueueSVMFree);
    LOAD_CL(clEnqueueSVMMemcpy);
    LOAD_CL(clEnqueueSVMMemFill);
    LOAD_CL(clEnqueueSVMMap);
    LOAD_CL(clEnqueueSVMUnmap);
    LOAD_CL(clEnqueueSVMMigrateMem);
    LOAD_CL(clGetExtensionFunctionAddress);
    LOAD_CL(clGetExtensionFunctionAddressForPlatform);
    LOAD_CL(clCreateFromGLBuffer);
    LOAD_CL(clCreateFromGLRenderbuffer);
    LOAD_CL(clCreateFromGLTexture);
    LOAD_CL(clCreateFromGLTexture2D);
    LOAD_CL(clCreateFromGLTexture3D);
    LOAD_CL(clGetGLObjectInfo);
    LOAD_CL(clGetGLTextureInfo);
    LOAD_CL(clEnqueueAcquireGLObjects);
    LOAD_CL(clEnqueueReleaseGLObjects);
#define LOAD_CL_EXT(name) do { \
    pfn_##name _f = (pfn_##name)dlsym(cl_lib, #name); \
    if (!_f && host_clGetExtensionFunctionAddress) \
        _f = (pfn_##name)host_clGetExtensionFunctionAddress(#name); \
    host_##name.store(_f); \
} while (0)
    LOAD_CL_EXT(clGetGLContextInfoKHR);
    LOAD_CL_EXT(clCreateEventFromGLsyncKHR);
    LOAD_CL_EXT(clCreateSubDevicesEXT);
    LOAD_CL_EXT(clRetainDeviceEXT);
    LOAD_CL_EXT(clReleaseDeviceEXT);
    LOAD_CL_EXT(clGetKernelSubGroupInfoKHR);
#undef LOAD_CL_EXT
#undef LOAD_CL

    TT_TRACE("opencl: loaded host libOpenCL.so.1 (%p)\n", cl_lib);
}

static inline void cl_ensure_host(void)
{
    pthread_once(&cl_init_once, cl_load_host_impl);
}

/* ---- UAF-proof & thread-safe Host SysV -> Windows WINAPI callback trampolines ---- */

struct CallbackRecord {
    void *guest_fn;
    void *guest_user;
};

struct ContextNotifyTrack {
    uintptr_t notify_id;
    uint32_t  ext_refs;
};

pthread_mutex_t cl_cb_lock = PTHREAD_MUTEX_INITIALIZER;
uintptr_t cl_next_cb_id = 1;
std::unordered_map<uintptr_t, CallbackRecord> cl_ctx_notify_cbs;
std::unordered_map<cl_context, ContextNotifyTrack> cl_ctx_tracks;
std::unordered_map<uintptr_t, CallbackRecord> cl_oneshot_cbs;

static uintptr_t alloc_cb_id_locked(void)
{
    for (uint32_t i = 0; i < 65536; i++) {
        uintptr_t id = cl_next_cb_id++;
        if (id == 0) id = cl_next_cb_id++;
        if (cl_ctx_notify_cbs.find(id) == cl_ctx_notify_cbs.end() &&
            cl_oneshot_cbs.find(id) == cl_oneshot_cbs.end())
            return id;
    }
    return 0;
}

static uintptr_t register_oneshot_cb(void *guest_fn, void *guest_user)
{
    tt::ScopedLock lk(cl_cb_lock);
    if (!tt::try_hash_insert_probe(cl_oneshot_cbs)) return 0;
    uintptr_t id = alloc_cb_id_locked();
    if (id) cl_oneshot_cbs.emplace(id, CallbackRecord{ guest_fn, guest_user });
    return id;
}

static void cancel_oneshot_cb(uintptr_t id)
{
    if (!id) return;
    tt::ScopedLock lk(cl_cb_lock);
    cl_oneshot_cbs.erase(id);
}

static bool take_oneshot_cb(uintptr_t id, CallbackRecord *out)
{
    tt::ScopedLock lk(cl_cb_lock);
    auto it = cl_oneshot_cbs.find(id);
    if (it == cl_oneshot_cbs.end()) return false;
    *out = it->second;
    cl_oneshot_cbs.erase(it);
    return true;
}

static uintptr_t register_ctx_notify_cb(win_cl_context_notify_fn fn, void *user)
{
    tt::ScopedLock lk(cl_cb_lock);
    if (!tt::try_hash_insert_probe(cl_ctx_notify_cbs)) return 0;
    uintptr_t id = alloc_cb_id_locked();
    if (id) cl_ctx_notify_cbs.emplace(id, CallbackRecord{ (void *)fn, user });
    return id;
}

static void unregister_ctx_notify_cb(uintptr_t id)
{
    if (!id) return;
    tt::ScopedLock lk(cl_cb_lock);
    cl_ctx_notify_cbs.erase(id);
}

static void host_ctx_notify_tramp(const char *errinfo, const void *private_info, size_t cb, void *user_data)
{
    uintptr_t id = (uintptr_t)user_data;
    CallbackRecord rec = { nullptr, nullptr };
    {
        tt::ScopedLock lk(cl_cb_lock);
        auto it = cl_ctx_notify_cbs.find(id);
        if (it != cl_ctx_notify_cbs.end()) rec = it->second;
    }
    if (tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_context_notify_fn)rec.guest_fn)(errinfo, private_info, cb, rec.guest_user);
    }
}

static void host_ctx_notify_cleanup_tramp(cl_context ctx, void *user_data)
{
    (void)ctx;
    uintptr_t id = (uintptr_t)user_data;
    tt::ScopedLock lk(cl_cb_lock);
    cl_ctx_notify_cbs.erase(id);
}

static bool attach_ctx_notify_track(cl_context ctx, uintptr_t notify_id)
{
    if (!ctx || !notify_id) return true;
    pfn_clSetContextDestructorCallback fn = host_clSetContextDestructorCallback.load();
    if (fn && fn(ctx, host_ctx_notify_cleanup_tramp, (void *)notify_id) == CL_SUCCESS) {
        /* OpenCL 3.0 destructor callback owns cleanup of cl_ctx_notify_cbs[notify_id]. */
        return true;
    }
    /* Fallback for OpenCL < 3.0 drivers: track external refcount by (ctx, notify_id).
     * Note: external refcount drops to 0 when the guest releases its last handle (even if
     * internal driver objects still hold refs), safely dropping any late reports without UAF.
     * Erase any stale record for a reused context address before overwriting. */
    tt::ScopedLock lk(cl_cb_lock);
    auto old_it = cl_ctx_tracks.find(ctx);
    if (old_it != cl_ctx_tracks.end()) {
        cl_ctx_notify_cbs.erase(old_it->second.notify_id);
        old_it->second = ContextNotifyTrack{ notify_id, 1 };
        return true;
    }
    if (!tt::try_hash_insert_probe(cl_ctx_tracks)) {
        cl_ctx_notify_cbs.erase(notify_id);
        return false;
    }
    cl_ctx_tracks.emplace(ctx, ContextNotifyTrack{ notify_id, 1 });
    return true;
}

static void host_program_notify_tramp(cl_program program, void *user_data)
{
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)user_data, &rec) && tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_program_notify_fn)rec.guest_fn)(program, rec.guest_user);
    }
}

static void host_mem_dtor_tramp(cl_mem memobj, void *user_data)
{
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)user_data, &rec) && tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_mem_dtor_fn)rec.guest_fn)(memobj, rec.guest_user);
    }
}

static void host_event_cb_tramp(cl_event event, cl_int status, void *user_data)
{
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)user_data, &rec) && tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_event_cb_fn)rec.guest_fn)(event, status, rec.guest_user);
    }
}

static void host_ctx_dtor_tramp(cl_context ctx, void *user_data)
{
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)user_data, &rec) && tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_ctx_dtor_fn)rec.guest_fn)(ctx, rec.guest_user);
    }
}

static void host_svm_free_tramp(cl_command_queue queue, cl_uint num_svm_pointers, void *svm_pointers[], void *user_data)
{
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)user_data, &rec) && tt_code_callable(rec.guest_fn)) {
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_svm_free_fn)rec.guest_fn)(queue, num_svm_pointers, svm_pointers, rec.guest_user);
    }
}

struct NativeKernelHeader {
    uint64_t cb_id;
    uint64_t orig_cb_args;
};
static_assert(sizeof(NativeKernelHeader) == 16, "NativeKernelHeader alignment");

static void host_native_kernel_tramp(void *wrapped_args)
{
    if (!wrapped_args) return;
    NativeKernelHeader hdr = {};
    memcpy(&hdr, wrapped_args, sizeof(hdr));
    CallbackRecord rec = {};
    if (take_oneshot_cb((uintptr_t)hdr.cb_id, &rec) && tt_code_callable(rec.guest_fn)) {
        void *user_args = hdr.orig_cb_args ? ((uint8_t *)wrapped_args + sizeof(NativeKernelHeader)) : nullptr;
        tt_ensure_thread();
        tt::AppCall app;
        ((win_cl_native_kernel_fn)rec.guest_fn)(user_args);
    }
}

} /* anonymous namespace */

/* ==================================================================
 *  Platform & Device APIs
 * ================================================================== */

static WINAPI cl_int tt_clGetPlatformIDs(cl_uint num_entries, cl_platform_id *platforms, cl_uint *num_platforms)
{
    if ((num_entries == 0 && platforms != nullptr) || (platforms == nullptr && num_platforms == nullptr))
        return CL_INVALID_VALUE;
    if (num_platforms && !tt_mem_writable(num_platforms, sizeof(cl_uint)))
        return CL_INVALID_VALUE;
    if (platforms && !tt_probe_write_array(platforms, num_entries, sizeof(cl_platform_id)))
        return CL_INVALID_VALUE;

    cl_ensure_host();
    if (!host_clGetPlatformIDs) {
        if (num_platforms) {
            cl_uint zero = 0;
            (void)tt_poke_copy(num_platforms, &zero, sizeof(zero));
        }
        return CL_PLATFORM_NOT_FOUND_KHR;
    }

    cl_uint n = 0;
    cl_int r = host_clGetPlatformIDs(0, nullptr, &n);
    if (r == CL_PLATFORM_NOT_FOUND_KHR) {
        if (num_platforms) {
            cl_uint zero = 0;
            (void)tt_poke_copy(num_platforms, &zero, sizeof(zero));
        }
        return r;
    }
    if (r != CL_SUCCESS) return r;
    cl_uint cap = (platforms && n > 0) ? (n < num_entries ? n : num_entries) : 0;
    std::unique_ptr<cl_platform_id, decltype(&free)> tmp(
        cap ? (cl_platform_id *)calloc(cap, sizeof(cl_platform_id)) : nullptr, free);
    if (cap && !tmp) return CL_OUT_OF_HOST_MEMORY;
    if (cap) {
        r = host_clGetPlatformIDs(cap, tmp.get(), &n);
        if (r != CL_SUCCESS) return r;
    }
    static std::atomic<bool> icds_refreshed{false};
    if (!icds_refreshed.exchange(true, std::memory_order_acq_rel))
        tt_nostop_refresh();
    if (num_platforms && !tt_poke_copy(num_platforms, &n, sizeof(n))) return CL_INVALID_VALUE;
    cl_uint copy_n = n < cap ? n : cap;
    if (platforms && copy_n > 0 && !tt_poke_copy(platforms, tmp.get(), (size_t)copy_n * sizeof(cl_platform_id)))
        return CL_INVALID_VALUE;
    return CL_SUCCESS;
}

static WINAPI cl_int tt_clGetPlatformInfo(cl_platform_id platform, cl_platform_info param_name,
                                          size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetPlatformInfo || !valid_cl_obj(platform))
        return CL_INVALID_PLATFORM;
    if (param_name == CL_PLATFORM_EXTENSIONS) {
        size_t unix_size = 0, alloc_sz = 0;
        cl_int r = host_clGetPlatformInfo(platform, param_name, 0, nullptr, &unix_size);
        if (r != CL_SUCCESS) return r;
        if (__builtin_add_overflow(unix_size, (size_t)1u, &alloc_sz)) return CL_OUT_OF_HOST_MEMORY;
        std::vector<char> raw;
        if (!tt::try_vec_grow(raw, alloc_sz)) return CL_OUT_OF_HOST_MEMORY;
        raw.assign(alloc_sz, 0);
        if (unix_size > 0) {
            r = host_clGetPlatformInfo(platform, param_name, unix_size, raw.data(), nullptr);
            if (r != CL_SUCCESS) return r;
        }
        return filter_extension_string(raw.data(), param_value_size, param_value, param_value_size_ret);
    }
    if (param_name == CL_PLATFORM_EXTENSIONS_WITH_VERSION) {
        size_t unix_size = 0;
        cl_int r = host_clGetPlatformInfo(platform, param_name, 0, nullptr, &unix_size);
        if (r != CL_SUCCESS) return r;
        if (unix_size % sizeof(cl_name_version) != 0) return CL_INVALID_VALUE;
        size_t count = unix_size / sizeof(cl_name_version);
        std::vector<cl_name_version> raw;
        if (count && !tt::try_vec_grow(raw, count)) return CL_OUT_OF_HOST_MEMORY;
        raw.resize(count);
        if (unix_size > 0) {
            r = host_clGetPlatformInfo(platform, param_name, unix_size, raw.data(), nullptr);
            if (r != CL_SUCCESS) return r;
        }
        return filter_extensions_with_version(raw.data(), count, param_value_size, param_value, param_value_size_ret);
    }
    size_t sz_ret = 0;
    cl_int r = host_clGetPlatformInfo(platform, param_name, param_value_size, param_value,
                                      param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret)
        (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetDeviceIDs(cl_platform_id platform, cl_device_type device_type,
                                       cl_uint num_entries, cl_device_id *devices, cl_uint *num_devices)
{
    if ((num_entries == 0 && devices != nullptr) || (devices == nullptr && num_devices == nullptr))
        return CL_INVALID_VALUE;
    if (num_devices && !tt_mem_writable(num_devices, sizeof(cl_uint)))
        return CL_INVALID_VALUE;
    if (devices && !tt_probe_write_array(devices, num_entries, sizeof(cl_device_id)))
        return CL_INVALID_VALUE;

    cl_ensure_host();
    if (!host_clGetDeviceIDs)
        return CL_INVALID_PLATFORM;
    if (platform && !valid_cl_obj(platform))
        return CL_INVALID_PLATFORM;

    cl_uint n = 0;
    cl_int r = host_clGetDeviceIDs(platform, device_type, 0, nullptr, &n);
    if (r != CL_SUCCESS) return r;
    cl_uint cap = (devices && n > 0) ? (n < num_entries ? n : num_entries) : 0;
    std::unique_ptr<cl_device_id, decltype(&free)> tmp(
        cap ? (cl_device_id *)calloc(cap, sizeof(cl_device_id)) : nullptr, free);
    if (cap && !tmp) return CL_OUT_OF_HOST_MEMORY;
    if (cap) {
        r = host_clGetDeviceIDs(platform, device_type, cap, tmp.get(), &n);
        if (r != CL_SUCCESS) return r;
    }
    if (num_devices && !tt_poke_copy(num_devices, &n, sizeof(n))) return CL_INVALID_VALUE;
    cl_uint copy_n = n < cap ? n : cap;
    if (devices && copy_n > 0 && !tt_poke_copy(devices, tmp.get(), (size_t)copy_n * sizeof(cl_device_id)))
        return CL_INVALID_VALUE;
    return CL_SUCCESS;
}

static WINAPI cl_int tt_clGetDeviceInfo(cl_device_id device, cl_device_info param_name,
                                        size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetDeviceInfo || !valid_cl_obj(device))
        return CL_INVALID_DEVICE;
    if (param_name == CL_DEVICE_EXTENSIONS) {
        size_t unix_size = 0, alloc_sz = 0;
        cl_int r = host_clGetDeviceInfo(device, param_name, 0, nullptr, &unix_size);
        if (r != CL_SUCCESS) return r;
        if (__builtin_add_overflow(unix_size, (size_t)1u, &alloc_sz)) return CL_OUT_OF_HOST_MEMORY;
        std::vector<char> raw;
        if (!tt::try_vec_grow(raw, alloc_sz)) return CL_OUT_OF_HOST_MEMORY;
        raw.assign(alloc_sz, 0);
        if (unix_size > 0) {
            r = host_clGetDeviceInfo(device, param_name, unix_size, raw.data(), nullptr);
            if (r != CL_SUCCESS) return r;
        }
        return filter_extension_string(raw.data(), param_value_size, param_value, param_value_size_ret);
    }
    if (param_name == CL_DEVICE_EXTENSIONS_WITH_VERSION) {
        size_t unix_size = 0;
        cl_int r = host_clGetDeviceInfo(device, param_name, 0, nullptr, &unix_size);
        if (r != CL_SUCCESS) return r;
        if (unix_size % sizeof(cl_name_version) != 0) return CL_INVALID_VALUE;
        size_t count = unix_size / sizeof(cl_name_version);
        std::vector<cl_name_version> raw;
        if (count && !tt::try_vec_grow(raw, count)) return CL_OUT_OF_HOST_MEMORY;
        raw.resize(count);
        if (unix_size > 0) {
            r = host_clGetDeviceInfo(device, param_name, unix_size, raw.data(), nullptr);
            if (r != CL_SUCCESS) return r;
        }
        return filter_extensions_with_version(raw.data(), count, param_value_size, param_value, param_value_size_ret);
    }
    size_t sz_ret = 0;
    cl_int r = host_clGetDeviceInfo(device, param_name, param_value_size, param_value,
                                    param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret)
        (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clCreateSubDevices(cl_device_id in_device, const cl_device_partition_property *properties,
                                           cl_uint num_devices, cl_device_id *out_devices, cl_uint *num_devices_ret)
{
    if (num_devices_ret && !tt_mem_writable(num_devices_ret, sizeof(cl_uint))) return CL_INVALID_VALUE;
    if (out_devices && !tt_probe_write_array(out_devices, num_devices, sizeof(cl_device_id))) return CL_INVALID_VALUE;
    if (!properties || !probe_partition_props(properties)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clCreateSubDevices || !valid_cl_obj(in_device)) return CL_INVALID_DEVICE;
    cl_uint n = 0;
    cl_int r = host_clCreateSubDevices(in_device, properties, num_devices, out_devices, num_devices_ret ? &n : nullptr);
    if (r == CL_SUCCESS && num_devices_ret) (void)tt_poke_copy(num_devices_ret, &n, sizeof(n));
    return r;
}

static WINAPI cl_int tt_clRetainDevice(cl_device_id device)
{
    cl_ensure_host();
    if (!host_clRetainDevice || !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    return host_clRetainDevice(device);
}

static WINAPI cl_int tt_clReleaseDevice(cl_device_id device)
{
    cl_ensure_host();
    if (!host_clReleaseDevice || !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    return host_clReleaseDevice(device);
}

static WINAPI cl_int tt_clSetDefaultDeviceCommandQueue(cl_context context, cl_device_id device, cl_command_queue queue)
{
    cl_ensure_host();
    if (!host_clSetDefaultDeviceCommandQueue) return CL_INVALID_OPERATION;
    if (!valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    if (!valid_cl_obj(device)) return CL_INVALID_DEVICE;
    if (!valid_cl_obj(queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clSetDefaultDeviceCommandQueue(context, device, queue);
}

static WINAPI cl_int tt_clGetDeviceAndHostTimer(cl_device_id device, cl_ulong *device_timestamp, cl_ulong *host_timestamp)
{
    if (!device_timestamp || !host_timestamp) return CL_INVALID_VALUE;
    if (!tt_mem_writable(device_timestamp, sizeof(cl_ulong)) || !tt_mem_writable(host_timestamp, sizeof(cl_ulong)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetDeviceAndHostTimer || !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    cl_ulong dt = 0, ht = 0;
    cl_int r = host_clGetDeviceAndHostTimer(device, &dt, &ht);
    if (r == CL_SUCCESS) {
        (void)tt_poke_copy(device_timestamp, &dt, sizeof(dt));
        (void)tt_poke_copy(host_timestamp, &ht, sizeof(ht));
    }
    return r;
}

static WINAPI cl_int tt_clGetHostTimer(cl_device_id device, cl_ulong *host_timestamp)
{
    if (!host_timestamp || !tt_mem_writable(host_timestamp, sizeof(cl_ulong))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetHostTimer || !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    cl_ulong ht = 0;
    cl_int r = host_clGetHostTimer(device, &ht);
    if (r == CL_SUCCESS) (void)tt_poke_copy(host_timestamp, &ht, sizeof(ht));
    return r;
}

/* ==================================================================
 *  Context APIs
 * ================================================================== */

static WINAPI cl_context tt_clCreateContext(const cl_context_properties *properties, cl_uint num_devices,
                                            const cl_device_id *devices, win_cl_context_notify_fn pfn_notify,
                                            void *user_data, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (num_devices == 0 || !devices || (!pfn_notify && user_data != nullptr)) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    if (!tt_probe_read_array(devices, num_devices, sizeof(cl_device_id))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_int prop_err = validate_context_properties(properties);
    if (prop_err != CL_SUCCESS) {
        set_err_safe(errcode_ret, prop_err);
        return nullptr;
    }
    for (cl_uint i = 0; i < num_devices; i++) {
        cl_device_id d = nullptr;
        if (!tt_peek_copy(&d, devices + i, sizeof(d)) || !valid_cl_obj(d)) {
            set_err_safe(errcode_ret, CL_INVALID_DEVICE);
            return nullptr;
        }
    }

    cl_ensure_host();
    if (!host_clCreateContext) {
        set_err_safe(errcode_ret, CL_INVALID_PLATFORM);
        return nullptr;
    }

    uintptr_t cb_id = 0;
    if (pfn_notify) {
        cb_id = register_ctx_notify_cb(pfn_notify, user_data);
        if (!cb_id) {
            set_err_safe(errcode_ret, CL_OUT_OF_HOST_MEMORY);
            return nullptr;
        }
    }

    cl_int err = CL_SUCCESS;
    cl_context ctx = host_clCreateContext(properties, num_devices, devices,
                                          pfn_notify ? host_ctx_notify_tramp : nullptr,
                                          pfn_notify ? (void *)cb_id : nullptr,
                                          &err);
    if (ctx) {
        if (cb_id && !attach_ctx_notify_track(ctx, cb_id)) {
            if (host_clReleaseContext) host_clReleaseContext(ctx);
            set_err_safe(errcode_ret, CL_OUT_OF_HOST_MEMORY);
            return nullptr;
        }
    } else if (cb_id) {
        unregister_ctx_notify_cb(cb_id);
    }
    set_err_safe(errcode_ret, err);
    return ctx;
}

static WINAPI cl_context tt_clCreateContextFromType(const cl_context_properties *properties, cl_device_type device_type,
                                                    win_cl_context_notify_fn pfn_notify, void *user_data,
                                                    cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!pfn_notify && user_data != nullptr) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_int prop_err = validate_context_properties(properties);
    if (prop_err != CL_SUCCESS) {
        set_err_safe(errcode_ret, prop_err);
        return nullptr;
    }

    cl_ensure_host();
    if (!host_clCreateContextFromType) {
        set_err_safe(errcode_ret, CL_INVALID_PLATFORM);
        return nullptr;
    }

    uintptr_t cb_id = 0;
    if (pfn_notify) {
        cb_id = register_ctx_notify_cb(pfn_notify, user_data);
        if (!cb_id) {
            set_err_safe(errcode_ret, CL_OUT_OF_HOST_MEMORY);
            return nullptr;
        }
    }

    cl_int err = CL_SUCCESS;
    cl_context ctx = host_clCreateContextFromType(properties, device_type,
                                                  pfn_notify ? host_ctx_notify_tramp : nullptr,
                                                  pfn_notify ? (void *)cb_id : nullptr,
                                                  &err);
    if (ctx) {
        if (cb_id && !attach_ctx_notify_track(ctx, cb_id)) {
            if (host_clReleaseContext) host_clReleaseContext(ctx);
            set_err_safe(errcode_ret, CL_OUT_OF_HOST_MEMORY);
            return nullptr;
        }
    } else if (cb_id) {
        unregister_ctx_notify_cb(cb_id);
    }
    set_err_safe(errcode_ret, err);
    return ctx;
}

static WINAPI cl_int tt_clRetainContext(cl_context context)
{
    cl_ensure_host();
    if (!host_clRetainContext || !valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    cl_int r = host_clRetainContext(context);
    if (r == CL_SUCCESS) {
        tt::ScopedLock lk(cl_cb_lock);
        auto it = cl_ctx_tracks.find(context);
        if (it != cl_ctx_tracks.end()) it->second.ext_refs++;
    }
    return r;
}

static WINAPI cl_int tt_clReleaseContext(cl_context context)
{
    cl_ensure_host();
    if (!host_clReleaseContext || !valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    /* Snapshot tracked notify_id BEFORE releasing so a reused context pointer
     * from another thread's clCreateContext cannot trigger an ABA mismatch. */
    uintptr_t snapped_id = 0;
    {
        tt::ScopedLock lk(cl_cb_lock);
        auto pre = cl_ctx_tracks.find(context);
        if (pre != cl_ctx_tracks.end()) snapped_id = pre->second.notify_id;
    }

    cl_int r = host_clReleaseContext(context);
    if (r == CL_SUCCESS && snapped_id) {
        tt::ScopedLock lk(cl_cb_lock);
        auto it = cl_ctx_tracks.find(context);
        if (it != cl_ctx_tracks.end() && it->second.notify_id == snapped_id) {
            if (it->second.ext_refs > 0) it->second.ext_refs--;
            if (it->second.ext_refs == 0) {
                cl_ctx_notify_cbs.erase(snapped_id);
                cl_ctx_tracks.erase(it);
            }
        }
    }
    return r;
}

static WINAPI cl_int tt_clGetContextInfo(cl_context context, cl_context_info param_name,
                                         size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetContextInfo || !valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    size_t sz_ret = 0;
    cl_int r = host_clGetContextInfo(context, param_name, param_value_size, param_value,
                                     param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clSetContextDestructorCallback(cl_context context, win_cl_ctx_dtor_fn pfn_notify, void *user_data)
{
    if (!pfn_notify) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    if (!host_clSetContextDestructorCallback) return CL_INVALID_OPERATION;

    uintptr_t id = register_oneshot_cb((void *)pfn_notify, user_data);
    if (!id) return CL_OUT_OF_HOST_MEMORY;
    cl_int r = host_clSetContextDestructorCallback(context, host_ctx_dtor_tramp, (void *)id);
    if (r != CL_SUCCESS) cancel_oneshot_cb(id);
    return r;
}

/* ==================================================================
 *  Command Queue APIs
 * ================================================================== */

static WINAPI cl_command_queue tt_clCreateCommandQueue(cl_context context, cl_device_id device,
                                                       cl_command_queue_properties properties, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!valid_cl_obj(device)) { set_err_safe(errcode_ret, CL_INVALID_DEVICE); return nullptr; }
    if (!host_clCreateCommandQueue) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_command_queue q = host_clCreateCommandQueue(context, device, properties, &err);
    set_err_safe(errcode_ret, err);
    return q;
}

static WINAPI cl_command_queue tt_clCreateCommandQueueWithProperties(cl_context context, cl_device_id device,
                                                                     const cl_queue_properties *properties,
                                                                     cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_int prop_err = validate_object_properties(properties);
    if (prop_err != CL_SUCCESS) { set_err_safe(errcode_ret, prop_err); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!valid_cl_obj(device)) { set_err_safe(errcode_ret, CL_INVALID_DEVICE); return nullptr; }
    if (!host_clCreateCommandQueueWithProperties) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_command_queue q = host_clCreateCommandQueueWithProperties(context, device, properties, &err);
    set_err_safe(errcode_ret, err);
    return q;
}

static WINAPI cl_int tt_clRetainCommandQueue(cl_command_queue command_queue)
{
    cl_ensure_host();
    if (!host_clRetainCommandQueue || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clRetainCommandQueue(command_queue);
}

static WINAPI cl_int tt_clReleaseCommandQueue(cl_command_queue command_queue)
{
    cl_ensure_host();
    if (!host_clReleaseCommandQueue || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clReleaseCommandQueue(command_queue);
}

static WINAPI cl_int tt_clGetCommandQueueInfo(cl_command_queue command_queue, cl_command_queue_info param_name,
                                              size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetCommandQueueInfo || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    size_t sz_ret = 0;
    cl_int r = host_clGetCommandQueueInfo(command_queue, param_name, param_value_size, param_value,
                                          param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clSetCommandQueueProperty(cl_command_queue command_queue, cl_command_queue_properties properties,
                                                  cl_bool enable, cl_command_queue_properties *old_properties)
{
    if (old_properties && !tt_mem_writable(old_properties, sizeof(cl_command_queue_properties)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clSetCommandQueueProperty) return CL_INVALID_QUEUE_PROPERTIES;
    cl_command_queue_properties old_p = 0;
    cl_int r = host_clSetCommandQueueProperty(command_queue, properties, enable, old_properties ? &old_p : nullptr);
    if (r == CL_SUCCESS && old_properties) (void)tt_poke_copy(old_properties, &old_p, sizeof(old_p));
    return r;
}

/* ==================================================================
 *  Memory Object & SVM APIs
 * ================================================================== */

static WINAPI cl_mem tt_clCreateBuffer(cl_context context, cl_mem_flags flags, size_t size,
                                       void *host_ptr, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if ((flags & (CL_MEM_COPY_HOST_PTR | CL_MEM_USE_HOST_PTR)) && host_ptr && size > 0 &&
        !tt_mem_readable(host_ptr, size)) {
        set_err_safe(errcode_ret, CL_INVALID_HOST_PTR);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clCreateBuffer.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = fn(context, flags, size, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateBufferWithProperties(cl_context context, const cl_mem_properties *properties,
                                                     cl_mem_flags flags, size_t size, void *host_ptr,
                                                     cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_int prop_err = validate_object_properties(properties);
    if (prop_err != CL_SUCCESS) { set_err_safe(errcode_ret, prop_err); return nullptr; }
    if ((flags & (CL_MEM_COPY_HOST_PTR | CL_MEM_USE_HOST_PTR)) && host_ptr && size > 0 &&
        !tt_mem_readable(host_ptr, size)) {
        set_err_safe(errcode_ret, CL_INVALID_HOST_PTR);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clCreateBufferWithProperties.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = fn(context, properties, flags, size, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateSubBuffer(cl_mem buffer, cl_mem_flags flags, cl_buffer_create_type buffer_create_type,
                                          const void *buffer_create_info, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!buffer_create_info || !tt_mem_readable(buffer_create_info, sizeof(size_t) * 2)) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(buffer)) { set_err_safe(errcode_ret, CL_INVALID_MEM_OBJECT); return nullptr; }
    if (!host_clCreateSubBuffer) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateSubBuffer(buffer, flags, buffer_create_type, buffer_create_info, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static size_t opencl_image_elem_bytes(const cl_image_format &fmt)
{
    if (fmt.image_channel_order == 0x10BEu /* CL_DEPTH_STENCIL */ &&
        fmt.image_channel_data_type == 0x10DEu /* CL_FLOAT */)
        return 8;
    switch (fmt.image_channel_data_type) {
    case 0x10D4u /* CL_UNORM_SHORT_565 */:
    case 0x10D5u /* CL_UNORM_SHORT_555 */:
        return 2;
    case 0x10D6u /* CL_UNORM_INT_101010 */:
    case 0x10DFu /* CL_UNORM_INT24 */:
    case 0x10E0u /* CL_UNORM_INT_101010_2 */:
        return 4;
    default: break;
    }
    size_t ch_bytes = 0;
    switch (fmt.image_channel_data_type) {
    case 0x10D0u: case 0x10D2u: case 0x10D7u: case 0x10DAu: ch_bytes = 1; break;
    case 0x10D1u: case 0x10D3u: case 0x10D8u: case 0x10DBu: case 0x10DDu: ch_bytes = 2; break;
    case 0x10D9u: case 0x10DCu: case 0x10DEu: ch_bytes = 4; break;
    default: return 0;
    }
    size_t nch = 0;
    switch (fmt.image_channel_order) {
    case 0x10B0u: case 0x10B1u: case 0x10B8u: case 0x10B9u: case 0x10BDu: case 0x10BEu: nch = 1; break;
    case 0x10B2u: case 0x10B3u: case 0x10BAu: nch = 2; break;
    case 0x10B4u: case 0x10BBu: case 0x10BFu: nch = 3; break;
    case 0x10B5u: case 0x10B6u: case 0x10B7u: case 0x10BCu: case 0x10C0u: case 0x10C1u: case 0x10C2u: case 0x10C3u: nch = 4; break;
    default: return 0;
    }
    return nch * ch_bytes;
}

static cl_int probe_image_host_ptr(cl_mem_flags flags, const cl_image_format &fmt,
                                   const cl_image_desc &desc, void *host_ptr)
{
    if (!(flags & (CL_MEM_COPY_HOST_PTR | CL_MEM_USE_HOST_PTR)) || !host_ptr) return CL_SUCCESS;
    const bool need_write = (flags & CL_MEM_USE_HOST_PTR) && !(flags & CL_MEM_READ_ONLY);
    auto check_range = [&](size_t bytes) -> cl_int {
        if (!bytes) return CL_SUCCESS;
        if (!tt_mem_readable(host_ptr, bytes)) return CL_INVALID_HOST_PTR;
        if (need_write && !tt_mem_writable(host_ptr, bytes)) return CL_INVALID_HOST_PTR;
        return CL_SUCCESS;
    };
    size_t elem = opencl_image_elem_bytes(fmt);
    if (!elem) return check_range(1);
    if (!desc.image_width) return check_range(1);
    size_t min_row = 0;
    if (__builtin_mul_overflow(desc.image_width, elem, &min_row)) return CL_INVALID_HOST_PTR;
    size_t row_pitch = desc.image_row_pitch ? desc.image_row_pitch : min_row;
    if (row_pitch < min_row) return check_range(1);
    size_t total = 0, extra = 0;
    switch (desc.image_type) {
    case 0x10F4u /* CL_MEM_OBJECT_IMAGE1D */:
    case 0x10F6u /* CL_MEM_OBJECT_IMAGE1D_BUFFER */:
        total = min_row;
        break;
    case 0x10F5u /* CL_MEM_OBJECT_IMAGE1D_ARRAY */: {
        if (!desc.image_array_size) return check_range(1);
        size_t sp = desc.image_slice_pitch ? desc.image_slice_pitch : row_pitch;
        if (sp < min_row) return check_range(1);
        if (desc.image_array_size > 1) {
            if (__builtin_mul_overflow(desc.image_array_size - 1, sp, &extra) ||
                __builtin_add_overflow(extra, min_row, &total)) return CL_INVALID_HOST_PTR;
        } else total = min_row;
        break;
    }
    case 0x10F1u /* CL_MEM_OBJECT_IMAGE2D */:
        if (!desc.image_height) return check_range(1);
        if (desc.image_height > 1) {
            if (__builtin_mul_overflow(desc.image_height - 1, row_pitch, &extra) ||
                __builtin_add_overflow(extra, min_row, &total)) return CL_INVALID_HOST_PTR;
        } else total = min_row;
        break;
    case 0x10F2u /* CL_MEM_OBJECT_IMAGE3D */:
    case 0x10F3u /* CL_MEM_OBJECT_IMAGE2D_ARRAY */: {
        size_t slices = (desc.image_type == 0x10F2u) ? desc.image_depth : desc.image_array_size;
        if (!desc.image_height || !slices) return check_range(1);
        size_t min_slice = 0;
        if (__builtin_mul_overflow(row_pitch, desc.image_height, &min_slice)) return CL_INVALID_HOST_PTR;
        size_t sp = desc.image_slice_pitch ? desc.image_slice_pitch : min_slice;
        if (sp < min_slice) return check_range(1);
        size_t plane = min_row;
        if (desc.image_height > 1) {
            if (__builtin_mul_overflow(desc.image_height - 1, row_pitch, &extra) ||
                __builtin_add_overflow(extra, min_row, &plane)) return CL_INVALID_HOST_PTR;
        }
        if (slices > 1) {
            if (__builtin_mul_overflow(slices - 1, sp, &extra) ||
                __builtin_add_overflow(extra, plane, &total)) return CL_INVALID_HOST_PTR;
        } else total = plane;
        break;
    }
    default:
        return check_range(1);
    }
    return check_range(total);
}

static WINAPI cl_mem tt_clCreateImage(cl_context context, cl_mem_flags flags, const cl_image_format *image_format,
                                      const cl_image_desc *image_desc, void *host_ptr, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_image_format fmt{};
    cl_image_desc desc{};
    if (!image_format || !tt_mem_readable(image_format, sizeof(fmt)) || !tt_peek_copy(&fmt, image_format, sizeof(fmt)) ||
        !image_desc || !tt_mem_readable(image_desc, sizeof(desc)) || !tt_peek_copy(&desc, image_desc, sizeof(desc))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_int herr = probe_image_host_ptr(flags, fmt, desc, host_ptr);
    if (herr != CL_SUCCESS) { set_err_safe(errcode_ret, herr); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (desc.mem_object && !valid_cl_obj(desc.mem_object)) { set_err_safe(errcode_ret, CL_INVALID_MEM_OBJECT); return nullptr; }
    if (!host_clCreateImage) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateImage(context, flags, &fmt, &desc, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateImageWithProperties(cl_context context, const cl_mem_properties *properties,
                                                    cl_mem_flags flags, const cl_image_format *image_format,
                                                    const cl_image_desc *image_desc, void *host_ptr,
                                                    cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_int prop_err = validate_object_properties(properties);
    if (prop_err != CL_SUCCESS) { set_err_safe(errcode_ret, prop_err); return nullptr; }
    cl_image_format fmt{};
    cl_image_desc desc{};
    if (!image_format || !tt_mem_readable(image_format, sizeof(fmt)) || !tt_peek_copy(&fmt, image_format, sizeof(fmt)) ||
        !image_desc || !tt_mem_readable(image_desc, sizeof(desc)) || !tt_peek_copy(&desc, image_desc, sizeof(desc))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_int herr = probe_image_host_ptr(flags, fmt, desc, host_ptr);
    if (herr != CL_SUCCESS) { set_err_safe(errcode_ret, herr); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (desc.mem_object && !valid_cl_obj(desc.mem_object)) { set_err_safe(errcode_ret, CL_INVALID_MEM_OBJECT); return nullptr; }
    if (!host_clCreateImageWithProperties) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateImageWithProperties(context, properties, flags, &fmt, &desc, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateImage2D(cl_context context, cl_mem_flags flags, const cl_image_format *image_format,
                                        size_t image_width, size_t image_height, size_t image_row_pitch,
                                        void *host_ptr, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_image_format fmt{};
    if (!image_format || !tt_mem_readable(image_format, sizeof(fmt)) || !tt_peek_copy(&fmt, image_format, sizeof(fmt))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_image_desc desc{};
    desc.image_type = 0x10F1u;
    desc.image_width = image_width;
    desc.image_height = image_height;
    desc.image_row_pitch = image_row_pitch;
    cl_int herr = probe_image_host_ptr(flags, fmt, desc, host_ptr);
    if (herr != CL_SUCCESS) { set_err_safe(errcode_ret, herr); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateImage2D) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateImage2D(context, flags, &fmt, image_width, image_height, image_row_pitch, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateImage3D(cl_context context, cl_mem_flags flags, const cl_image_format *image_format,
                                        size_t image_width, size_t image_height, size_t image_depth,
                                        size_t image_row_pitch, size_t image_slice_pitch,
                                        void *host_ptr, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_image_format fmt{};
    if (!image_format || !tt_mem_readable(image_format, sizeof(fmt)) || !tt_peek_copy(&fmt, image_format, sizeof(fmt))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_image_desc desc{};
    desc.image_type = 0x10F2u;
    desc.image_width = image_width;
    desc.image_height = image_height;
    desc.image_depth = image_depth;
    desc.image_row_pitch = image_row_pitch;
    desc.image_slice_pitch = image_slice_pitch;
    cl_int herr = probe_image_host_ptr(flags, fmt, desc, host_ptr);
    if (herr != CL_SUCCESS) { set_err_safe(errcode_ret, herr); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateImage3D) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateImage3D(context, flags, &fmt, image_width, image_height, image_depth,
                                    image_row_pitch, image_slice_pitch, host_ptr, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreatePipe(cl_context context, cl_mem_flags flags, cl_uint pipe_packet_size,
                                     cl_uint pipe_max_packets, const cl_pipe_properties *properties,
                                     cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (properties) {
        if (!probe_zero_term_pairs(properties)) { set_err_safe(errcode_ret, CL_INVALID_PROPERTY); return nullptr; }
        cl_pipe_properties first = 0;
        if (!tt_peek_copy(&first, properties, sizeof(first))) { set_err_safe(errcode_ret, CL_INVALID_PROPERTY); return nullptr; }
        /* Per OpenCL 2.0-3.0 spec, no pipe properties are defined; non-empty list is invalid. */
        if (first != 0) { set_err_safe(errcode_ret, CL_INVALID_VALUE); return nullptr; }
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreatePipe) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreatePipe(context, flags, pipe_packet_size, pipe_max_packets, properties, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_int tt_clRetainMemObject(cl_mem memobj)
{
    cl_ensure_host();
    if (!host_clRetainMemObject || !valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    return host_clRetainMemObject(memobj);
}

static WINAPI cl_int tt_clReleaseMemObject(cl_mem memobj)
{
    cl_ensure_host();
    if (!host_clReleaseMemObject || !valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    return host_clReleaseMemObject(memobj);
}

static WINAPI cl_int tt_clGetSupportedImageFormats(cl_context context, cl_mem_flags flags,
                                                   cl_mem_object_type image_type, cl_uint num_entries,
                                                   cl_image_format *image_formats, cl_uint *num_image_formats)
{
    if (num_entries == 0 && image_formats != nullptr) return CL_INVALID_VALUE;
    if (num_image_formats && !tt_mem_writable(num_image_formats, sizeof(cl_uint))) return CL_INVALID_VALUE;
    if (image_formats && !tt_probe_write_array(image_formats, num_entries, sizeof(cl_image_format))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetSupportedImageFormats || !valid_cl_obj(context)) return CL_INVALID_CONTEXT;
    cl_uint n = 0;
    cl_int r = host_clGetSupportedImageFormats(context, flags, image_type, num_entries, image_formats,
                                               num_image_formats ? &n : nullptr);
    if (r == CL_SUCCESS && num_image_formats) (void)tt_poke_copy(num_image_formats, &n, sizeof(n));
    return r;
}

static WINAPI cl_int tt_clGetMemObjectInfo(cl_mem memobj, cl_mem_info param_name,
                                           size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetMemObjectInfo || !valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    size_t sz_ret = 0;
    cl_int r = host_clGetMemObjectInfo(memobj, param_name, param_value_size, param_value,
                                       param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetImageInfo(cl_mem image, cl_image_info param_name,
                                       size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetImageInfo || !valid_cl_obj(image)) return CL_INVALID_MEM_OBJECT;
    size_t sz_ret = 0;
    cl_int r = host_clGetImageInfo(image, param_name, param_value_size, param_value,
                                   param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetPipeInfo(cl_mem pipe, cl_pipe_info param_name,
                                      size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetPipeInfo || !valid_cl_obj(pipe)) return CL_INVALID_MEM_OBJECT;
    size_t sz_ret = 0;
    cl_int r = host_clGetPipeInfo(pipe, param_name, param_value_size, param_value,
                                  param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clSetMemObjectDestructorCallback(cl_mem memobj, win_cl_mem_dtor_fn pfn_notify, void *user_data)
{
    if (!pfn_notify) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clSetMemObjectDestructorCallback || !valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    uintptr_t id = register_oneshot_cb((void *)pfn_notify, user_data);
    if (!id) return CL_OUT_OF_HOST_MEMORY;
    cl_int r = host_clSetMemObjectDestructorCallback(memobj, host_mem_dtor_tramp, (void *)id);
    if (r != CL_SUCCESS) cancel_oneshot_cb(id);
    return r;
}

static WINAPI void *tt_clSVMAlloc(cl_context context, cl_svm_mem_flags flags, size_t size, cl_uint alignment)
{
    cl_ensure_host();
    if (!host_clSVMAlloc || !valid_cl_obj(context)) return nullptr;
    return host_clSVMAlloc(context, flags, size, alignment);
}

static WINAPI void tt_clSVMFree(cl_context context, void *svm_pointer)
{
    cl_ensure_host();
    if (!host_clSVMFree || !valid_cl_obj(context)) return;
    host_clSVMFree(context, svm_pointer);
}

/* ==================================================================
 *  Sampler APIs
 * ================================================================== */

static WINAPI cl_sampler tt_clCreateSampler(cl_context context, cl_bool normalized_coords,
                                            cl_addressing_mode addressing_mode, cl_filter_mode filter_mode,
                                            cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateSampler) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_sampler s = host_clCreateSampler(context, normalized_coords, addressing_mode, filter_mode, &err);
    set_err_safe(errcode_ret, err);
    return s;
}

static WINAPI cl_sampler tt_clCreateSamplerWithProperties(cl_context context, const cl_sampler_properties *properties,
                                                          cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_int prop_err = validate_object_properties(properties);
    if (prop_err != CL_SUCCESS) { set_err_safe(errcode_ret, prop_err); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateSamplerWithProperties) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_sampler s = host_clCreateSamplerWithProperties(context, properties, &err);
    set_err_safe(errcode_ret, err);
    return s;
}

static WINAPI cl_int tt_clRetainSampler(cl_sampler sampler)
{
    cl_ensure_host();
    if (!host_clRetainSampler || !valid_cl_obj(sampler)) return CL_INVALID_SAMPLER;
    return host_clRetainSampler(sampler);
}

static WINAPI cl_int tt_clReleaseSampler(cl_sampler sampler)
{
    cl_ensure_host();
    if (!host_clReleaseSampler || !valid_cl_obj(sampler)) return CL_INVALID_SAMPLER;
    return host_clReleaseSampler(sampler);
}

static WINAPI cl_int tt_clGetSamplerInfo(cl_sampler sampler, cl_sampler_info param_name,
                                         size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetSamplerInfo || !valid_cl_obj(sampler)) return CL_INVALID_SAMPLER;
    size_t sz_ret = 0;
    cl_int r = host_clGetSamplerInfo(sampler, param_name, param_value_size, param_value,
                                     param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

/* ==================================================================
 *  Program APIs
 * ================================================================== */

static WINAPI cl_program tt_clCreateProgramWithSource(cl_context context, cl_uint count, const char **strings,
                                                      const size_t *lengths, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (count == 0 || !strings || !tt_probe_read_array(strings, count, sizeof(const char *)) ||
        (lengths && !tt_probe_read_array(lengths, count, sizeof(size_t)))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    for (cl_uint i = 0; i < count; i++) {
        const char *s = nullptr;
        size_t slen = 0;
        if (!tt_peek_copy(&s, strings + i, sizeof(s)) ||
            (lengths && !tt_peek_copy(&slen, lengths + i, sizeof(slen))) || !s) {
            set_err_safe(errcode_ret, CL_INVALID_VALUE);
            return nullptr;
        }
        if (slen == 0) {
            size_t n = 0;
            if (!tt_safe_strnlen(s, 1, SIZE_MAX, &n)) {
                set_err_safe(errcode_ret, CL_INVALID_VALUE);
                return nullptr;
            }
        } else if (!tt_mem_readable(s, slen)) {
            set_err_safe(errcode_ret, CL_INVALID_VALUE);
            return nullptr;
        }
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clCreateProgramWithSource.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_program p = fn(context, count, strings, lengths, &err);
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_program tt_clCreateProgramWithBinary(cl_context context, cl_uint num_devices,
                                                      const cl_device_id *device_list, const size_t *lengths,
                                                      const unsigned char **binaries, cl_int *binary_status,
                                                      cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (num_devices == 0 || !device_list || !lengths || !binaries ||
        !tt_probe_read_array(device_list, num_devices, sizeof(cl_device_id)) ||
        !tt_probe_read_array(lengths, num_devices, sizeof(size_t)) ||
        !tt_probe_read_array(binaries, num_devices, sizeof(const unsigned char *)) ||
        (binary_status && !tt_probe_write_array(binary_status, num_devices, sizeof(cl_int)))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    if (!probe_obj_array(device_list, num_devices)) {
        set_err_safe(errcode_ret, CL_INVALID_DEVICE);
        return nullptr;
    }
    for (cl_uint i = 0; i < num_devices; i++) {
        size_t blen = 0;
        const unsigned char *bptr = nullptr;
        if (!tt_peek_copy(&blen, lengths + i, sizeof(blen)) ||
            !tt_peek_copy(&bptr, binaries + i, sizeof(bptr)) ||
            blen == 0 || !bptr || !tt_mem_readable(bptr, blen)) {
            set_err_safe(errcode_ret, CL_INVALID_VALUE);
            return nullptr;
        }
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clCreateProgramWithBinary.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_program p = fn(context, num_devices, device_list, lengths, binaries, binary_status, &err);
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_program tt_clCreateProgramWithBuiltInKernels(cl_context context, cl_uint num_devices,
                                                              const cl_device_id *device_list,
                                                              const char *kernel_names, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (num_devices == 0 || !device_list || !tt_probe_read_array(device_list, num_devices, sizeof(cl_device_id)) ||
        !probe_cstr(kernel_names)) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    if (!probe_obj_array(device_list, num_devices)) {
        set_err_safe(errcode_ret, CL_INVALID_DEVICE);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clCreateProgramWithBuiltInKernels.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_program p = fn(context, num_devices, device_list, kernel_names, &err);
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_program tt_clCreateProgramWithIL(cl_context context, const void *il, size_t length, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!il || length == 0 || !tt_mem_readable(il, length)) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateProgramWithIL) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_program p = host_clCreateProgramWithIL(context, il, length, &err);
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_int tt_clRetainProgram(cl_program program)
{
    cl_ensure_host();
    if (!host_clRetainProgram || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    return host_clRetainProgram(program);
}

static WINAPI cl_int tt_clReleaseProgram(cl_program program)
{
    cl_ensure_host();
    if (!host_clReleaseProgram || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    return host_clReleaseProgram(program);
}

static WINAPI cl_int tt_clBuildProgram(cl_program program, cl_uint num_devices, const cl_device_id *device_list,
                                       const char *options, win_cl_program_notify_fn pfn_notify, void *user_data)
{
    if ((!pfn_notify && user_data != nullptr) ||
        (num_devices > 0 && !device_list) || (num_devices == 0 && device_list != nullptr) ||
        (num_devices > 0 && !tt_probe_read_array(device_list, num_devices, sizeof(cl_device_id))) ||
        (options && !probe_cstr(options)))
        return CL_INVALID_VALUE;
    if (num_devices > 0 && !probe_obj_array(device_list, num_devices)) return CL_INVALID_DEVICE;
    cl_ensure_host();
    auto fn = host_clBuildProgram.load();
    if (!fn || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;

    uintptr_t id = 0;
    if (pfn_notify) {
        id = register_oneshot_cb((void *)pfn_notify, user_data);
        if (!id) return CL_OUT_OF_HOST_MEMORY;
    }
    cl_int r = fn(program, num_devices, device_list, options,
                  pfn_notify ? host_program_notify_tramp : nullptr,
                  pfn_notify ? (void *)id : nullptr);
    if (r != CL_SUCCESS && id) cancel_oneshot_cb(id);
    return r;
}

static WINAPI cl_int tt_clCompileProgram(cl_program program, cl_uint num_devices, const cl_device_id *device_list,
                                         const char *options, cl_uint num_input_headers,
                                         const cl_program *input_headers, const char **header_include_names,
                                         win_cl_program_notify_fn pfn_notify, void *user_data)
{
    if ((!pfn_notify && user_data != nullptr) ||
        (num_devices > 0 && !device_list) || (num_devices == 0 && device_list != nullptr) ||
        (num_devices > 0 && !tt_probe_read_array(device_list, num_devices, sizeof(cl_device_id))) ||
        (num_input_headers > 0 && (!input_headers || !header_include_names)) ||
        (num_input_headers == 0 && (input_headers || header_include_names)) ||
        (num_input_headers > 0 && (!tt_probe_read_array(input_headers, num_input_headers, sizeof(cl_program)) ||
                                   !tt_probe_read_array(header_include_names, num_input_headers, sizeof(const char *)))) ||
        (options && !probe_cstr(options)))
        return CL_INVALID_VALUE;
    if (num_devices > 0 && !probe_obj_array(device_list, num_devices)) return CL_INVALID_DEVICE;
    if (num_input_headers > 0) {
        if (!probe_obj_array(input_headers, num_input_headers)) return CL_INVALID_PROGRAM;
        for (cl_uint i = 0; i < num_input_headers; i++) {
            const char *hname = nullptr;
            if (!tt_peek_copy(&hname, header_include_names + i, sizeof(hname)) || !probe_cstr(hname))
                return CL_INVALID_VALUE;
        }
    }
    cl_ensure_host();
    auto fn = host_clCompileProgram.load();
    if (!fn || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;

    uintptr_t id = 0;
    if (pfn_notify) {
        id = register_oneshot_cb((void *)pfn_notify, user_data);
        if (!id) return CL_OUT_OF_HOST_MEMORY;
    }
    cl_int r = fn(program, num_devices, device_list, options,
                  num_input_headers, input_headers, header_include_names,
                  pfn_notify ? host_program_notify_tramp : nullptr,
                  pfn_notify ? (void *)id : nullptr);
    if (r != CL_SUCCESS && id) cancel_oneshot_cb(id);
    return r;
}

static WINAPI cl_program tt_clLinkProgram(cl_context context, cl_uint num_devices, const cl_device_id *device_list,
                                          const char *options, cl_uint num_input_programs,
                                          const cl_program *input_programs, win_cl_program_notify_fn pfn_notify,
                                          void *user_data, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if ((!pfn_notify && user_data != nullptr) ||
        (num_devices > 0 && !device_list) || (num_devices == 0 && device_list != nullptr) ||
        (num_devices > 0 && !tt_probe_read_array(device_list, num_devices, sizeof(cl_device_id))) ||
        (num_input_programs == 0 || !input_programs || !tt_probe_read_array(input_programs, num_input_programs, sizeof(cl_program))) ||
        (options && !probe_cstr(options))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    if (num_devices > 0 && !probe_obj_array(device_list, num_devices)) {
        set_err_safe(errcode_ret, CL_INVALID_DEVICE);
        return nullptr;
    }
    if (!probe_obj_array(input_programs, num_input_programs)) {
        set_err_safe(errcode_ret, CL_INVALID_PROGRAM);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = host_clLinkProgram.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }

    uintptr_t id = 0;
    if (pfn_notify) {
        id = register_oneshot_cb((void *)pfn_notify, user_data);
        if (!id) {
            set_err_safe(errcode_ret, CL_OUT_OF_HOST_MEMORY);
            return nullptr;
        }
    }
    cl_int err = CL_SUCCESS;
    cl_program p = fn(context, num_devices, device_list, options,
                      num_input_programs, input_programs,
                      pfn_notify ? host_program_notify_tramp : nullptr,
                      pfn_notify ? (void *)id : nullptr, &err);
    if (!p && id) cancel_oneshot_cb(id);
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_int tt_clSetProgramReleaseCallback(cl_program program, win_cl_program_notify_fn pfn_notify, void *user_data)
{
    if (!pfn_notify) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    if (!host_clSetProgramReleaseCallback) return CL_INVALID_OPERATION;
    uintptr_t id = register_oneshot_cb((void *)pfn_notify, user_data);
    if (!id) return CL_OUT_OF_HOST_MEMORY;
    cl_int r = host_clSetProgramReleaseCallback(program, host_program_notify_tramp, (void *)id);
    if (r != CL_SUCCESS) cancel_oneshot_cb(id);
    return r;
}

static WINAPI cl_int tt_clSetProgramSpecializationConstant(cl_program program, cl_uint spec_id,
                                                           size_t spec_size, const void *spec_value)
{
    if (!spec_value || spec_size == 0 || !tt_mem_readable(spec_value, spec_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    if (!host_clSetProgramSpecializationConstant) return CL_INVALID_OPERATION;
    return host_clSetProgramSpecializationConstant(program, spec_id, spec_size, spec_value);
}

static WINAPI cl_int tt_clUnloadCompiler(void)
{
    cl_ensure_host();
    if (!host_clUnloadCompiler) return CL_SUCCESS;
    return host_clUnloadCompiler();
}

static WINAPI cl_int tt_clUnloadPlatformCompiler(cl_platform_id platform)
{
    cl_ensure_host();
    if (!host_clUnloadPlatformCompiler || !valid_cl_obj(platform)) return CL_INVALID_PLATFORM;
    return host_clUnloadPlatformCompiler(platform);
}

static WINAPI cl_int tt_clGetProgramInfo(cl_program program, cl_program_info param_name,
                                         size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetProgramInfo || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    size_t sz_ret = 0;
    cl_int r = host_clGetProgramInfo(program, param_name, param_value_size, param_value,
                                     param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetProgramBuildInfo(cl_program program, cl_device_id device,
                                              cl_program_build_info param_name, size_t param_value_size,
                                              void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    if (!valid_cl_obj(device)) return CL_INVALID_DEVICE;
    if (!host_clGetProgramBuildInfo) return CL_INVALID_PROGRAM;
    size_t sz_ret = 0;
    cl_int r = host_clGetProgramBuildInfo(program, device, param_name, param_value_size, param_value,
                                          param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

/* ==================================================================
 *  Kernel APIs
 * ================================================================== */

static WINAPI cl_kernel tt_clCreateKernel(cl_program program, const char *kernel_name, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!probe_cstr(kernel_name)) { set_err_safe(errcode_ret, CL_INVALID_VALUE); return nullptr; }
    cl_ensure_host();
    if (!valid_cl_obj(program)) { set_err_safe(errcode_ret, CL_INVALID_PROGRAM); return nullptr; }
    if (!host_clCreateKernel) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_kernel k = host_clCreateKernel(program, kernel_name, &err);
    set_err_safe(errcode_ret, err);
    return k;
}

static WINAPI cl_int tt_clCreateKernelsInProgram(cl_program program, cl_uint num_kernels,
                                                 cl_kernel *kernels, cl_uint *num_kernels_ret)
{
    if (num_kernels_ret && !tt_mem_writable(num_kernels_ret, sizeof(cl_uint))) return CL_INVALID_VALUE;
    if (kernels && !tt_probe_write_array(kernels, num_kernels, sizeof(cl_kernel))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clCreateKernelsInProgram || !valid_cl_obj(program)) return CL_INVALID_PROGRAM;
    cl_uint n = 0;
    cl_int r = host_clCreateKernelsInProgram(program, num_kernels, kernels, num_kernels_ret ? &n : nullptr);
    if (r == CL_SUCCESS && num_kernels_ret) (void)tt_poke_copy(num_kernels_ret, &n, sizeof(n));
    return r;
}

static WINAPI cl_kernel tt_clCloneKernel(cl_kernel source_kernel, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(source_kernel)) { set_err_safe(errcode_ret, CL_INVALID_KERNEL); return nullptr; }
    if (!host_clCloneKernel) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_kernel k = host_clCloneKernel(source_kernel, &err);
    set_err_safe(errcode_ret, err);
    return k;
}

static WINAPI cl_int tt_clRetainKernel(cl_kernel kernel)
{
    cl_ensure_host();
    if (!host_clRetainKernel || !valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    return host_clRetainKernel(kernel);
}

static WINAPI cl_int tt_clReleaseKernel(cl_kernel kernel)
{
    cl_ensure_host();
    if (!host_clReleaseKernel || !valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    return host_clReleaseKernel(kernel);
}

static WINAPI cl_int tt_clSetKernelArg(cl_kernel kernel, cl_uint arg_index, size_t arg_size, const void *arg_value)
{
    if (arg_value && arg_size > 0 && !tt_mem_readable(arg_value, arg_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clSetKernelArg || !valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    return host_clSetKernelArg(kernel, arg_index, arg_size, arg_value);
}

static WINAPI cl_int tt_clSetKernelArgSVMPointer(cl_kernel kernel, cl_uint arg_index, const void *arg_value)
{
    cl_ensure_host();
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    if (!host_clSetKernelArgSVMPointer) return CL_INVALID_OPERATION;
    return host_clSetKernelArgSVMPointer(kernel, arg_index, arg_value);
}

static WINAPI cl_int tt_clSetKernelExecInfo(cl_kernel kernel, cl_kernel_exec_info param_name,
                                            size_t param_value_size, const void *param_value)
{
    if (param_value && param_value_size > 0 && !tt_mem_readable(param_value, param_value_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    if (!host_clSetKernelExecInfo) return CL_INVALID_OPERATION;
    return host_clSetKernelExecInfo(kernel, param_name, param_value_size, param_value);
}

static WINAPI cl_int tt_clGetKernelInfo(cl_kernel kernel, cl_kernel_info param_name,
                                        size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetKernelInfo || !valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    size_t sz_ret = 0;
    cl_int r = host_clGetKernelInfo(kernel, param_name, param_value_size, param_value,
                                    param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetKernelArgInfo(cl_kernel kernel, cl_uint arg_indx, cl_kernel_arg_info param_name,
                                           size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetKernelArgInfo || !valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    size_t sz_ret = 0;
    cl_int r = host_clGetKernelArgInfo(kernel, arg_indx, param_name, param_value_size, param_value,
                                       param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetKernelWorkGroupInfo(cl_kernel kernel, cl_device_id device,
                                                 cl_kernel_work_group_info param_name, size_t param_value_size,
                                                 void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    if (device && !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    if (!host_clGetKernelWorkGroupInfo) return CL_INVALID_KERNEL;
    size_t sz_ret = 0;
    cl_int r = host_clGetKernelWorkGroupInfo(kernel, device, param_name, param_value_size, param_value,
                                             param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clGetKernelSubGroupInfo(cl_kernel kernel, cl_device_id device,
                                                cl_kernel_sub_group_info param_name, size_t input_value_size,
                                                const void *input_value, size_t param_value_size,
                                                void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    if (input_value && input_value_size > 0 && !tt_mem_readable(input_value, input_value_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    if (device && !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    if (!host_clGetKernelSubGroupInfo) return CL_INVALID_OPERATION;
    size_t sz_ret = 0;
    cl_int r = host_clGetKernelSubGroupInfo(kernel, device, param_name, input_value_size, input_value,
                                            param_value_size, param_value, param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

/* ==================================================================
 *  Event & Profiling APIs
 * ================================================================== */

static WINAPI cl_int tt_clWaitForEvents(cl_uint num_events, const cl_event *event_list)
{
    if (num_events == 0 || !event_list || !tt_probe_read_array(event_list, num_events, sizeof(cl_event)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clWaitForEvents) return CL_INVALID_EVENT;
    for (cl_uint i = 0; i < num_events; i++) {
        cl_event ev = nullptr;
        if (!tt_peek_copy(&ev, event_list + i, sizeof(ev)) || !valid_cl_obj(ev)) return CL_INVALID_EVENT;
    }
    return host_clWaitForEvents(num_events, event_list);
}

static WINAPI cl_int tt_clGetEventInfo(cl_event event, cl_event_info param_name,
                                       size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetEventInfo || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    size_t sz_ret = 0;
    cl_int r = host_clGetEventInfo(event, param_name, param_value_size, param_value,
                                   param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_event tt_clCreateUserEvent(cl_context context, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateUserEvent) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_event ev = host_clCreateUserEvent(context, &err);
    set_err_safe(errcode_ret, err);
    return ev;
}

static WINAPI cl_int tt_clRetainEvent(cl_event event)
{
    cl_ensure_host();
    if (!host_clRetainEvent || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    return host_clRetainEvent(event);
}

static WINAPI cl_int tt_clReleaseEvent(cl_event event)
{
    cl_ensure_host();
    if (!host_clReleaseEvent || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    return host_clReleaseEvent(event);
}

static WINAPI cl_int tt_clSetUserEventStatus(cl_event event, cl_int execution_status)
{
    cl_ensure_host();
    if (!host_clSetUserEventStatus || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    return host_clSetUserEventStatus(event, execution_status);
}

static WINAPI cl_int tt_clSetEventCallback(cl_event event, cl_int command_exec_callback_type,
                                           win_cl_event_cb_fn pfn_notify, void *user_data)
{
    if (!pfn_notify) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clSetEventCallback || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    uintptr_t id = register_oneshot_cb((void *)pfn_notify, user_data);
    if (!id) return CL_OUT_OF_HOST_MEMORY;
    cl_int r = host_clSetEventCallback(event, command_exec_callback_type, host_event_cb_tramp, (void *)id);
    if (r != CL_SUCCESS) cancel_oneshot_cb(id);
    return r;
}

static WINAPI cl_int tt_clGetEventProfilingInfo(cl_event event, cl_profiling_info param_name,
                                                size_t param_value_size, void *param_value,
                                                size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clGetEventProfilingInfo || !valid_cl_obj(event)) return CL_INVALID_EVENT;
    size_t sz_ret = 0;
    cl_int r = host_clGetEventProfilingInfo(event, param_name, param_value_size, param_value,
                                            param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

/* ==================================================================
 *  Flush, Finish & Enqueue APIs
 * ================================================================== */

static WINAPI cl_int tt_clFlush(cl_command_queue command_queue)
{
    cl_ensure_host();
    if (!host_clFlush || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clFlush(command_queue);
}

static WINAPI cl_int tt_clFinish(cl_command_queue command_queue)
{
    cl_ensure_host();
    if (!host_clFinish || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clFinish(command_queue);
}

static WINAPI cl_int tt_clEnqueueReadBuffer(cl_command_queue command_queue, cl_mem buffer, cl_bool blocking_read,
                                            size_t offset, size_t size, void *ptr, cl_uint num_events_in_wait_list,
                                            const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!ptr || (size > 0 && !tt_mem_writable(ptr, size))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueReadBuffer || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueReadBuffer(command_queue, buffer, blocking_read, offset, size, ptr,
                                        num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static bool probe_rect_host_ptr(const void *ptr, const size_t host_offset[3], const size_t region[3],
                                size_t host_row_pitch, size_t host_slice_pitch, bool for_write)
{
    if (!ptr || region[0] == 0 || region[1] == 0 || region[2] == 0) return false;
    size_t hrp = host_row_pitch ? host_row_pitch : region[0];
    if (hrp < region[0]) return false;
    size_t min_slice = 0;
    if (__builtin_mul_overflow(region[1], hrp, &min_slice)) return false;
    size_t hsp = host_slice_pitch ? host_slice_pitch : min_slice;
    if (hsp < min_slice) return false;

    size_t off_z = 0, off_y = 0, off_zy = 0, start_off = 0;
    if (__builtin_mul_overflow(host_offset[2], hsp, &off_z) ||
        __builtin_mul_overflow(host_offset[1], hrp, &off_y) ||
        __builtin_add_overflow(off_z, off_y, &off_zy) ||
        __builtin_add_overflow(off_zy, host_offset[0], &start_off))
        return false;

    size_t span_z = 0, span_y = 0, span_zy = 0, span = 0;
    if (__builtin_mul_overflow(region[2] - 1, hsp, &span_z) ||
        __builtin_mul_overflow(region[1] - 1, hrp, &span_y) ||
        __builtin_add_overflow(span_z, span_y, &span_zy) ||
        __builtin_add_overflow(span_zy, region[0], &span))
        return false;

    uintptr_t base = (uintptr_t)ptr;
    if (__builtin_add_overflow(base, start_off, &base)) return false;
    return for_write ? tt_mem_writable((void *)base, span) : tt_mem_readable((const void *)base, span);
}

static bool probe_image_host_ptr(cl_mem image, const void *ptr, const size_t region[3],
                                 size_t row_pitch, size_t slice_pitch, bool for_write)
{
    constexpr cl_uint CL_MEM_TYPE_ = 0x1100;
    constexpr cl_uint CL_MEM_OBJECT_IMAGE1D_ARRAY_ = 0x10F5;
    constexpr cl_uint CL_IMAGE_ELEMENT_SIZE_ = 0x1111;
    size_t elem_sz = 0;
    if (!host_clGetImageInfo ||
        host_clGetImageInfo(image, CL_IMAGE_ELEMENT_SIZE_, sizeof(elem_sz), &elem_sz, nullptr) != CL_SUCCESS ||
        elem_sz == 0)
        return true; /* 1-byte probe already succeeded; let host validate image format */
    size_t row_bytes = 0;
    if (__builtin_mul_overflow(region[0], elem_sz, &row_bytes)) return false;
    size_t rp = row_pitch ? row_pitch : row_bytes;
    if (rp < row_bytes) return false;

    cl_uint mem_type = 0;
    bool is_1d_array = host_clGetMemObjectInfo &&
        host_clGetMemObjectInfo(image, CL_MEM_TYPE_, sizeof(mem_type), &mem_type, nullptr) == CL_SUCCESS &&
        mem_type == CL_MEM_OBJECT_IMAGE1D_ARRAY_;

    size_t span = 0;
    if (is_1d_array) {
        size_t sp = slice_pitch ? slice_pitch : rp;
        if (sp < rp) return false;
        size_t span_s = 0;
        if (__builtin_mul_overflow(region[1] - 1, sp, &span_s) ||
            __builtin_add_overflow(span_s, row_bytes, &span))
            return false;
    } else {
        size_t min_slice = 0;
        if (__builtin_mul_overflow(region[1], rp, &min_slice)) return false;
        size_t sp = slice_pitch ? slice_pitch : min_slice;
        if (sp < min_slice) return false;
        size_t span_z = 0, span_y = 0, span_zy = 0;
        if (__builtin_mul_overflow(region[2] - 1, sp, &span_z) ||
            __builtin_mul_overflow(region[1] - 1, rp, &span_y) ||
            __builtin_add_overflow(span_z, span_y, &span_zy) ||
            __builtin_add_overflow(span_zy, row_bytes, &span))
            return false;
    }
    return for_write ? tt_mem_writable(const_cast<void *>(ptr), span) : tt_mem_readable(ptr, span);
}

static WINAPI cl_int tt_clEnqueueReadBufferRect(cl_command_queue command_queue, cl_mem buffer, cl_bool blocking_read,
                                                const size_t *buffer_offset, const size_t *host_offset,
                                                const size_t *region, size_t buffer_row_pitch,
                                                size_t buffer_slice_pitch, size_t host_row_pitch,
                                                size_t host_slice_pitch, void *ptr, cl_uint num_events_in_wait_list,
                                                const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!buffer_offset || !host_offset || !region || !ptr ||
        !tt_probe_read_array(buffer_offset, 3, sizeof(size_t)) ||
        !tt_probe_read_array(host_offset, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    size_t boff[3], hoff[3], reg[3];
    if (!tt_peek_copy(boff, buffer_offset, sizeof(boff)) ||
        !tt_peek_copy(hoff, host_offset, sizeof(hoff)) ||
        !tt_peek_copy(reg, region, sizeof(reg)))
        return CL_INVALID_VALUE;
    if (!probe_rect_host_ptr(ptr, hoff, reg, host_row_pitch, host_slice_pitch, true))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueReadBufferRect || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueReadBufferRect(command_queue, buffer, blocking_read, boff, hoff, reg,
                                            buffer_row_pitch, buffer_slice_pitch, host_row_pitch, host_slice_pitch,
                                            ptr, num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueWriteBuffer(cl_command_queue command_queue, cl_mem buffer, cl_bool blocking_write,
                                             size_t offset, size_t size, const void *ptr,
                                             cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                             cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!ptr || (size > 0 && !tt_mem_readable(ptr, size))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueWriteBuffer || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueWriteBuffer(command_queue, buffer, blocking_write, offset, size, ptr,
                                         num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueWriteBufferRect(cl_command_queue command_queue, cl_mem buffer, cl_bool blocking_write,
                                                 const size_t *buffer_offset, const size_t *host_offset,
                                                 const size_t *region, size_t buffer_row_pitch,
                                                 size_t buffer_slice_pitch, size_t host_row_pitch,
                                                 size_t host_slice_pitch, const void *ptr,
                                                 cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                 cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!buffer_offset || !host_offset || !region || !ptr ||
        !tt_probe_read_array(buffer_offset, 3, sizeof(size_t)) ||
        !tt_probe_read_array(host_offset, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    size_t boff[3], hoff[3], reg[3];
    if (!tt_peek_copy(boff, buffer_offset, sizeof(boff)) ||
        !tt_peek_copy(hoff, host_offset, sizeof(hoff)) ||
        !tt_peek_copy(reg, region, sizeof(reg)))
        return CL_INVALID_VALUE;
    if (!probe_rect_host_ptr(ptr, hoff, reg, host_row_pitch, host_slice_pitch, false))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueWriteBufferRect || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueWriteBufferRect(command_queue, buffer, blocking_write, boff, hoff, reg,
                                             buffer_row_pitch, buffer_slice_pitch, host_row_pitch, host_slice_pitch,
                                             ptr, num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueFillBuffer(cl_command_queue command_queue, cl_mem buffer, const void *pattern,
                                            size_t pattern_size, size_t offset, size_t size,
                                            cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                            cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!pattern || pattern_size == 0 || !tt_mem_readable(pattern, pattern_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueFillBuffer || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueFillBuffer(command_queue, buffer, pattern, pattern_size, offset, size,
                                        num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueCopyBuffer(cl_command_queue command_queue, cl_mem src_buffer, cl_mem dst_buffer,
                                            size_t src_offset, size_t dst_offset, size_t size,
                                            cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                            cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    cl_ensure_host();
    if (!host_clEnqueueCopyBuffer || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(src_buffer) || !valid_cl_obj(dst_buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueCopyBuffer(command_queue, src_buffer, dst_buffer, src_offset, dst_offset, size,
                                        num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueCopyBufferRect(cl_command_queue command_queue, cl_mem src_buffer, cl_mem dst_buffer,
                                                const size_t *src_origin, const size_t *dst_origin,
                                                const size_t *region, size_t src_row_pitch, size_t src_slice_pitch,
                                                size_t dst_row_pitch, size_t dst_slice_pitch,
                                                cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!src_origin || !dst_origin || !region ||
        !tt_probe_read_array(src_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(dst_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueCopyBufferRect || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(src_buffer) || !valid_cl_obj(dst_buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueCopyBufferRect(command_queue, src_buffer, dst_buffer, src_origin, dst_origin, region,
                                            src_row_pitch, src_slice_pitch, dst_row_pitch, dst_slice_pitch,
                                            num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueReadImage(cl_command_queue command_queue, cl_mem image, cl_bool blocking_read,
                                           const size_t *origin, const size_t *region, size_t row_pitch,
                                           size_t slice_pitch, void *ptr, cl_uint num_events_in_wait_list,
                                           const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!origin || !region || !ptr ||
        !tt_probe_read_array(origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)) ||
        !tt_mem_writable(ptr, 1))
        return CL_INVALID_VALUE;
    size_t org[3], reg[3];
    if (!tt_peek_copy(org, origin, sizeof(org)) || !tt_peek_copy(reg, region, sizeof(reg)))
        return CL_INVALID_VALUE;
    if (reg[0] == 0 || reg[1] == 0 || reg[2] == 0) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueReadImage || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(image)) return CL_INVALID_MEM_OBJECT;
    if (!probe_image_host_ptr(image, ptr, reg, row_pitch, slice_pitch, true)) return CL_INVALID_VALUE;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueReadImage(command_queue, image, blocking_read, org, reg, row_pitch, slice_pitch,
                                       ptr, num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueWriteImage(cl_command_queue command_queue, cl_mem image, cl_bool blocking_write,
                                            const size_t *origin, const size_t *region, size_t input_row_pitch,
                                            size_t input_slice_pitch, const void *ptr,
                                            cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                            cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!origin || !region || !ptr ||
        !tt_probe_read_array(origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)) ||
        !tt_mem_readable(ptr, 1))
        return CL_INVALID_VALUE;
    size_t org[3], reg[3];
    if (!tt_peek_copy(org, origin, sizeof(org)) || !tt_peek_copy(reg, region, sizeof(reg)))
        return CL_INVALID_VALUE;
    if (reg[0] == 0 || reg[1] == 0 || reg[2] == 0) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueWriteImage || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(image)) return CL_INVALID_MEM_OBJECT;
    if (!probe_image_host_ptr(image, ptr, reg, input_row_pitch, input_slice_pitch, false)) return CL_INVALID_VALUE;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueWriteImage(command_queue, image, blocking_write, org, reg, input_row_pitch,
                                        input_slice_pitch, ptr, num_events_in_wait_list, event_wait_list,
                                        event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueFillImage(cl_command_queue command_queue, cl_mem image, const void *fill_color,
                                           const size_t *origin, const size_t *region,
                                           cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                           cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!fill_color || !origin || !region ||
        !tt_mem_readable(fill_color, 16) ||
        !tt_probe_read_array(origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueFillImage || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(image)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueFillImage(command_queue, image, fill_color, origin, region,
                                       num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueCopyImage(cl_command_queue command_queue, cl_mem src_image, cl_mem dst_image,
                                           const size_t *src_origin, const size_t *dst_origin, const size_t *region,
                                           cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                           cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!src_origin || !dst_origin || !region ||
        !tt_probe_read_array(src_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(dst_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueCopyImage || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(src_image) || !valid_cl_obj(dst_image)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueCopyImage(command_queue, src_image, dst_image, src_origin, dst_origin, region,
                                       num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueCopyImageToBuffer(cl_command_queue command_queue, cl_mem src_image, cl_mem dst_buffer,
                                                   const size_t *src_origin, const size_t *region, size_t dst_offset,
                                                   cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                   cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!src_origin || !region ||
        !tt_probe_read_array(src_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueCopyImageToBuffer || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(src_image) || !valid_cl_obj(dst_buffer)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueCopyImageToBuffer(command_queue, src_image, dst_buffer, src_origin, region, dst_offset,
                                               num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueCopyBufferToImage(cl_command_queue command_queue, cl_mem src_buffer, cl_mem dst_image,
                                                   size_t src_offset, const size_t *dst_origin, const size_t *region,
                                                   cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                   cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!dst_origin || !region ||
        !tt_probe_read_array(dst_origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueCopyBufferToImage || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(src_buffer) || !valid_cl_obj(dst_image)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueCopyBufferToImage(command_queue, src_buffer, dst_image, src_offset, dst_origin, region,
                                               num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI void *tt_clEnqueueMapBuffer(cl_command_queue command_queue, cl_mem buffer, cl_bool blocking_map,
                                          cl_map_flags map_flags, size_t offset, size_t size,
                                          cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                          cl_event *event, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) {
        set_err_safe(errcode_ret, CL_INVALID_EVENT_WAIT_LIST);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) { set_err_safe(errcode_ret, CL_INVALID_COMMAND_QUEUE); return nullptr; }
    if (!valid_cl_obj(buffer)) { set_err_safe(errcode_ret, CL_INVALID_MEM_OBJECT); return nullptr; }
    if (!host_clEnqueueMapBuffer) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_event ev = nullptr;
    cl_int err = CL_SUCCESS;
    void *p = host_clEnqueueMapBuffer(command_queue, buffer, blocking_map, map_flags, offset, size,
                                      num_events_in_wait_list, event_wait_list, event ? &ev : nullptr, &err);
    if (err == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI void *tt_clEnqueueMapImage(cl_command_queue command_queue, cl_mem image, cl_bool blocking_map,
                                         cl_map_flags map_flags, const size_t *origin, const size_t *region,
                                         size_t *image_row_pitch, size_t *image_slice_pitch,
                                         cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                         cl_event *event, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) {
        set_err_safe(errcode_ret, CL_INVALID_EVENT_WAIT_LIST);
        return nullptr;
    }
    if (!origin || !region || !image_row_pitch ||
        !tt_probe_read_array(origin, 3, sizeof(size_t)) ||
        !tt_probe_read_array(region, 3, sizeof(size_t)) ||
        !tt_mem_writable(image_row_pitch, sizeof(size_t)) ||
        (image_slice_pitch && !tt_mem_writable(image_slice_pitch, sizeof(size_t)))) {
        set_err_safe(errcode_ret, CL_INVALID_VALUE);
        return nullptr;
    }
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) { set_err_safe(errcode_ret, CL_INVALID_COMMAND_QUEUE); return nullptr; }
    if (!valid_cl_obj(image)) { set_err_safe(errcode_ret, CL_INVALID_MEM_OBJECT); return nullptr; }
    if (!host_clEnqueueMapImage) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    size_t rp = 0, sp = 0;
    cl_event ev = nullptr;
    cl_int err = CL_SUCCESS;
    void *p = host_clEnqueueMapImage(command_queue, image, blocking_map, map_flags, origin, region,
                                     &rp, image_slice_pitch ? &sp : nullptr,
                                     num_events_in_wait_list, event_wait_list, event ? &ev : nullptr, &err);
    if (err == CL_SUCCESS) {
        (void)tt_poke_copy(image_row_pitch, &rp, sizeof(rp));
        if (image_slice_pitch) (void)tt_poke_copy(image_slice_pitch, &sp, sizeof(sp));
        if (event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    }
    set_err_safe(errcode_ret, err);
    return p;
}

static WINAPI cl_int tt_clEnqueueUnmapMemObject(cl_command_queue command_queue, cl_mem memobj, void *mapped_ptr,
                                                cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    cl_ensure_host();
    if (!host_clEnqueueUnmapMemObject || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueUnmapMemObject(command_queue, memobj, mapped_ptr,
                                            num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueMigrateMemObjects(cl_command_queue command_queue, cl_uint num_mem_objects,
                                                   const cl_mem *mem_objects, cl_mem_migration_flags flags,
                                                   cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                                   cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (num_mem_objects == 0 || !mem_objects || !tt_probe_read_array(mem_objects, num_mem_objects, sizeof(cl_mem)))
        return CL_INVALID_VALUE;
    if (!probe_obj_array(mem_objects, num_mem_objects)) return CL_INVALID_MEM_OBJECT;
    cl_ensure_host();
    auto fn = host_clEnqueueMigrateMemObjects.load();
    if (!fn || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    cl_event ev = nullptr;
    cl_int r = fn(command_queue, num_mem_objects, mem_objects, flags,
                  num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueNDRangeKernel(cl_command_queue command_queue, cl_kernel kernel, cl_uint work_dim,
                                               const size_t *global_work_offset, const size_t *global_work_size,
                                               const size_t *local_work_size, cl_uint num_events_in_wait_list,
                                               const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (work_dim == 0 || work_dim > 64 || !global_work_size ||
        !tt_probe_read_array(global_work_size, work_dim, sizeof(size_t)) ||
        (global_work_offset && !tt_probe_read_array(global_work_offset, work_dim, sizeof(size_t))) ||
        (local_work_size && !tt_probe_read_array(local_work_size, work_dim, sizeof(size_t))))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueNDRangeKernel || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueNDRangeKernel(command_queue, kernel, work_dim, global_work_offset, global_work_size,
                                           local_work_size, num_events_in_wait_list, event_wait_list,
                                           event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueTask(cl_command_queue command_queue, cl_kernel kernel,
                                      cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                      cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    cl_ensure_host();
    if (!host_clEnqueueTask || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueTask(command_queue, kernel, num_events_in_wait_list, event_wait_list,
                                  event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueNativeKernel(cl_command_queue command_queue, win_cl_native_kernel_fn user_func,
                                              void *args, size_t cb_args, cl_uint num_mem_objects,
                                              const cl_mem *mem_list, const void **args_mem_loc,
                                              cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                              cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!tt_code_callable((const void *)user_func)) return CL_INVALID_VALUE;
    if ((!args && (cb_args > 0 || num_mem_objects > 0)) || (args && cb_args == 0)) return CL_INVALID_VALUE;
    if (num_mem_objects > 0 && (!mem_list || !args_mem_loc)) return CL_INVALID_VALUE;
    if (num_mem_objects == 0 && (mem_list || args_mem_loc)) return CL_INVALID_VALUE;
    if (args && !tt_mem_readable(args, cb_args)) return CL_INVALID_VALUE;
    if (num_mem_objects > 0 &&
        (!tt_probe_read_array(mem_list, num_mem_objects, sizeof(cl_mem)) ||
         !tt_probe_read_array(args_mem_loc, num_mem_objects, sizeof(const void *))))
        return CL_INVALID_VALUE;
    if (num_mem_objects > 0 && !probe_obj_array(mem_list, num_mem_objects))
        return CL_INVALID_MEM_OBJECT;

    cl_ensure_host();
    if (!host_clEnqueueNativeKernel || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;

    size_t total_cb = 0;
    if (__builtin_add_overflow(sizeof(NativeKernelHeader), cb_args, &total_cb)) return CL_OUT_OF_HOST_MEMORY;

    uintptr_t cb_id = register_oneshot_cb((void *)user_func, nullptr);
    if (!cb_id) return CL_OUT_OF_HOST_MEMORY;

    std::unique_ptr<uint8_t, decltype(&free)> wrapped((uint8_t *)calloc(1, total_cb), free);
    if (!wrapped) { cancel_oneshot_cb(cb_id); return CL_OUT_OF_HOST_MEMORY; }
    NativeKernelHeader hdr = { (uint64_t)cb_id, (uint64_t)cb_args };
    memcpy(wrapped.get(), &hdr, sizeof(hdr));
    if (cb_args > 0 && !tt_peek_copy(wrapped.get() + sizeof(hdr), args, cb_args)) {
        cancel_oneshot_cb(cb_id);
        return CL_INVALID_VALUE;
    }

    size_t mem_loc_bytes = 0;
    if (num_mem_objects > 0 && __builtin_mul_overflow((size_t)num_mem_objects, sizeof(const void *), &mem_loc_bytes)) {
        cancel_oneshot_cb(cb_id);
        return CL_OUT_OF_HOST_MEMORY;
    }
    std::unique_ptr<const void *, decltype(&free)> wrapped_mem_loc(
        num_mem_objects ? (const void **)calloc(num_mem_objects, sizeof(const void *)) : nullptr, free);
    if (num_mem_objects > 0) {
        if (!wrapped_mem_loc) { cancel_oneshot_cb(cb_id); return CL_OUT_OF_HOST_MEMORY; }
        uintptr_t base = (uintptr_t)args;
        for (cl_uint i = 0; i < num_mem_objects; i++) {
            const void *loc = nullptr;
            if (!tt_peek_copy(&loc, args_mem_loc + i, sizeof(loc))) {
                cancel_oneshot_cb(cb_id);
                return CL_INVALID_VALUE;
            }
            uintptr_t uloc = (uintptr_t)loc;
            if (uloc < base || cb_args < sizeof(void *) || (uloc - base) > (cb_args - sizeof(void *))) {
                cancel_oneshot_cb(cb_id);
                return CL_INVALID_VALUE;
            }
            wrapped_mem_loc.get()[i] = wrapped.get() + sizeof(hdr) + (uloc - base);
        }
    }

    cl_event ev = nullptr;
    cl_int r = host_clEnqueueNativeKernel(command_queue, host_native_kernel_tramp, wrapped.get(), total_cb,
                                          num_mem_objects, mem_list,
                                          num_mem_objects ? wrapped_mem_loc.get() : nullptr,
                                          num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r != CL_SUCCESS) {
        cancel_oneshot_cb(cb_id);
    } else if (event) {
        (void)tt_poke_copy(event, &ev, sizeof(ev));
    }
    return r;
}

static WINAPI cl_int tt_clEnqueueMarker(cl_command_queue command_queue, cl_event *event)
{
    if (!event || !tt_mem_writable(event, sizeof(cl_event))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!host_clEnqueueMarker || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueMarker(command_queue, &ev);
    if (r == CL_SUCCESS) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueMarkerWithWaitList(cl_command_queue command_queue, cl_uint num_events_in_wait_list,
                                                    const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    cl_ensure_host();
    if (!host_clEnqueueMarkerWithWaitList || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueMarkerWithWaitList(command_queue, num_events_in_wait_list, event_wait_list,
                                                event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueWaitForEvents(cl_command_queue command_queue, cl_uint num_events,
                                               const cl_event *event_list)
{
    if (num_events == 0 || !event_list || !tt_probe_read_array(event_list, num_events, sizeof(cl_event)))
        return CL_INVALID_VALUE;
    if (!probe_obj_array(event_list, num_events)) return CL_INVALID_EVENT;
    cl_ensure_host();
    if (!host_clEnqueueWaitForEvents || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clEnqueueWaitForEvents(command_queue, num_events, event_list);
}

static WINAPI cl_int tt_clEnqueueBarrier(cl_command_queue command_queue)
{
    cl_ensure_host();
    if (!host_clEnqueueBarrier || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    return host_clEnqueueBarrier(command_queue);
}

static WINAPI cl_int tt_clEnqueueBarrierWithWaitList(cl_command_queue command_queue, cl_uint num_events_in_wait_list,
                                                     const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    cl_ensure_host();
    if (!host_clEnqueueBarrierWithWaitList || !valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueBarrierWithWaitList(command_queue, num_events_in_wait_list, event_wait_list,
                                                 event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMFree(cl_command_queue command_queue, cl_uint num_svm_pointers,
                                         void *svm_pointers[], win_cl_svm_free_fn pfn_free_func, void *user_data,
                                         cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                         cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (num_svm_pointers == 0 || !svm_pointers || !tt_probe_read_array(svm_pointers, num_svm_pointers, sizeof(void *)))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMFree) return CL_INVALID_OPERATION;

    uintptr_t id = 0;
    if (pfn_free_func) {
        id = register_oneshot_cb((void *)pfn_free_func, user_data);
        if (!id) return CL_OUT_OF_HOST_MEMORY;
    }
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMFree(command_queue, num_svm_pointers, svm_pointers,
                                     pfn_free_func ? host_svm_free_tramp : nullptr,
                                     pfn_free_func ? (void *)id : nullptr,
                                     num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r != CL_SUCCESS && id) cancel_oneshot_cb(id);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMMemcpy(cl_command_queue command_queue, cl_bool blocking_copy, void *dst_ptr,
                                           const void *src_ptr, size_t size, cl_uint num_events_in_wait_list,
                                           const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!dst_ptr || !src_ptr) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMMemcpy) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMMemcpy(command_queue, blocking_copy, dst_ptr, src_ptr, size,
                                       num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMMemFill(cl_command_queue command_queue, void *svm_ptr, const void *pattern,
                                            size_t pattern_size, size_t size, cl_uint num_events_in_wait_list,
                                            const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!svm_ptr || !pattern || pattern_size == 0 || !tt_mem_readable(pattern, pattern_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMMemFill) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMMemFill(command_queue, svm_ptr, pattern, pattern_size, size,
                                        num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMMap(cl_command_queue command_queue, cl_bool blocking_map, cl_map_flags flags,
                                        void *svm_ptr, size_t size, cl_uint num_events_in_wait_list,
                                        const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!svm_ptr || size == 0) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMMap) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMMap(command_queue, blocking_map, flags, svm_ptr, size,
                                    num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMUnmap(cl_command_queue command_queue, void *svm_ptr,
                                          cl_uint num_events_in_wait_list, const cl_event *event_wait_list,
                                          cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (!svm_ptr) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMUnmap) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMUnmap(command_queue, svm_ptr, num_events_in_wait_list, event_wait_list,
                                      event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueSVMMigrateMem(cl_command_queue command_queue, cl_uint num_svm_pointers,
                                               const void **svm_pointers, const size_t *sizes,
                                               cl_mem_migration_flags flags, cl_uint num_events_in_wait_list,
                                               const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (num_svm_pointers == 0 || !svm_pointers ||
        !tt_probe_read_array(svm_pointers, num_svm_pointers, sizeof(const void *)) ||
        (sizes && !tt_probe_read_array(sizes, num_svm_pointers, sizeof(size_t))))
        return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    if (!host_clEnqueueSVMMigrateMem) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = host_clEnqueueSVMMigrateMem(command_queue, num_svm_pointers, svm_pointers, sizes, flags,
                                           num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

/* ==================================================================
 *  OpenGL Interop & Extension Thunks
 * ================================================================== */

static WINAPI cl_mem tt_clCreateFromGLBuffer(cl_context context, cl_mem_flags flags, cl_GLuint bufobj,
                                             cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateFromGLBuffer) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateFromGLBuffer(context, flags, bufobj, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateFromGLRenderbuffer(cl_context context, cl_mem_flags flags, cl_GLuint renderbuffer,
                                                   cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateFromGLRenderbuffer) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateFromGLRenderbuffer(context, flags, renderbuffer, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateFromGLTexture(cl_context context, cl_mem_flags flags, cl_GLenum texture_target,
                                              cl_GLint miplevel, cl_GLuint texture, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateFromGLTexture) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateFromGLTexture(context, flags, texture_target, miplevel, texture, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateFromGLTexture2D(cl_context context, cl_mem_flags flags, cl_GLenum texture_target,
                                                cl_GLint miplevel, cl_GLuint texture, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateFromGLTexture2D) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateFromGLTexture2D(context, flags, texture_target, miplevel, texture, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_mem tt_clCreateFromGLTexture3D(cl_context context, cl_mem_flags flags, cl_GLenum texture_target,
                                                cl_GLint miplevel, cl_GLuint texture, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    if (!host_clCreateFromGLTexture3D) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_mem m = host_clCreateFromGLTexture3D(context, flags, texture_target, miplevel, texture, &err);
    set_err_safe(errcode_ret, err);
    return m;
}

static WINAPI cl_int tt_clGetGLObjectInfo(cl_mem memobj, cl_gl_object_type *gl_object_type, cl_GLuint *gl_object_name)
{
    if (gl_object_type && !tt_mem_writable(gl_object_type, sizeof(cl_gl_object_type))) return CL_INVALID_VALUE;
    if (gl_object_name && !tt_mem_writable(gl_object_name, sizeof(cl_GLuint))) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    if (!host_clGetGLObjectInfo) return CL_INVALID_OPERATION;
    cl_gl_object_type t = 0;
    cl_GLuint n = 0;
    cl_int r = host_clGetGLObjectInfo(memobj, gl_object_type ? &t : nullptr, gl_object_name ? &n : nullptr);
    if (r == CL_SUCCESS) {
        if (gl_object_type) (void)tt_poke_copy(gl_object_type, &t, sizeof(t));
        if (gl_object_name) (void)tt_poke_copy(gl_object_name, &n, sizeof(n));
    }
    return r;
}

static WINAPI cl_int tt_clGetGLTextureInfo(cl_mem memobj, cl_gl_texture_info param_name, size_t param_value_size,
                                           void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(memobj)) return CL_INVALID_MEM_OBJECT;
    if (!host_clGetGLTextureInfo) return CL_INVALID_OPERATION;
    size_t sz_ret = 0;
    cl_int r = host_clGetGLTextureInfo(memobj, param_name, param_value_size, param_value,
                                       param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI cl_int tt_clEnqueueAcquireGLObjects(cl_command_queue command_queue, cl_uint num_objects,
                                                  const cl_mem *mem_objects, cl_uint num_events_in_wait_list,
                                                  const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (num_objects > 0 && (!mem_objects || !tt_probe_read_array(mem_objects, num_objects, sizeof(cl_mem))))
        return CL_INVALID_VALUE;
    if (num_objects > 0 && !probe_obj_array(mem_objects, num_objects)) return CL_INVALID_MEM_OBJECT;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    auto fn = host_clEnqueueAcquireGLObjects.load();
    if (!fn) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = fn(command_queue, num_objects, mem_objects,
                  num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

static WINAPI cl_int tt_clEnqueueReleaseGLObjects(cl_command_queue command_queue, cl_uint num_objects,
                                                  const cl_mem *mem_objects, cl_uint num_events_in_wait_list,
                                                  const cl_event *event_wait_list, cl_event *event)
{
    if (!probe_wait_list(num_events_in_wait_list, event_wait_list, event)) return CL_INVALID_EVENT_WAIT_LIST;
    if (num_objects > 0 && (!mem_objects || !tt_probe_read_array(mem_objects, num_objects, sizeof(cl_mem))))
        return CL_INVALID_VALUE;
    if (num_objects > 0 && !probe_obj_array(mem_objects, num_objects)) return CL_INVALID_MEM_OBJECT;
    cl_ensure_host();
    if (!valid_cl_obj(command_queue)) return CL_INVALID_COMMAND_QUEUE;
    auto fn = host_clEnqueueReleaseGLObjects.load();
    if (!fn) return CL_INVALID_OPERATION;
    cl_event ev = nullptr;
    cl_int r = fn(command_queue, num_objects, mem_objects,
                  num_events_in_wait_list, event_wait_list, event ? &ev : nullptr);
    if (r == CL_SUCCESS && event) (void)tt_poke_copy(event, &ev, sizeof(ev));
    return r;
}

/* Per-platform fallback table for vendor-private pointers returned only via
 * clGetExtensionFunctionAddressForPlatform (never overwrites ICD-dispatched slots). */
enum ExtPlatId : uint8_t {
    EXT_NONE = 0,
    EXT_CREATE_SUB_DEVICES = 1,
    EXT_RETAIN_DEVICE = 2,
    EXT_RELEASE_DEVICE = 3,
    EXT_CREATE_EVENT_GLSYNC = 4,
    EXT_GET_KERNEL_SUBGROUP = 5,
};
struct PlatExtKey {
    cl_platform_id plat;
    uint8_t id;
    bool operator==(const PlatExtKey &o) const { return plat == o.plat && id == o.id; }
};
struct PlatExtHash {
    size_t operator()(const PlatExtKey &k) const
    {
        return std::hash<void *>{}(k.plat) ^ ((size_t)k.id * 0x9e3779b9u);
    }
};
std::unordered_map<PlatExtKey, void *, PlatExtHash> cl_plat_exts;

static bool record_plat_ext(cl_platform_id plat, uint8_t id, void *fn)
{
    tt::ScopedLock lk(cl_cb_lock);
    PlatExtKey k{ plat, id };
    auto it = cl_plat_exts.find(k);
    if (it != cl_plat_exts.end()) {
        it->second = fn;
        return true;
    }
    if (!tt::try_hash_insert_probe(cl_plat_exts)) return false;
    cl_plat_exts.emplace(k, fn);
    return true;
}

static void *lookup_plat_ext(cl_platform_id plat, uint8_t id)
{
    if (!plat) return nullptr;
    tt::ScopedLock lk(cl_cb_lock);
    auto it = cl_plat_exts.find(PlatExtKey{ plat, id });
    return it != cl_plat_exts.end() ? it->second : nullptr;
}

static cl_platform_id platform_of_device(cl_device_id dev)
{
    constexpr cl_device_info CL_DEVICE_PLATFORM_ = 0x1031;
    cl_platform_id plat = nullptr;
    if (dev && host_clGetDeviceInfo &&
        host_clGetDeviceInfo(dev, CL_DEVICE_PLATFORM_, sizeof(plat), &plat, nullptr) == CL_SUCCESS)
        return plat;
    return nullptr;
}

static cl_platform_id platform_of_context(cl_context ctx)
{
    constexpr cl_context_info CL_CONTEXT_DEVICES_ = 0x1081;
    size_t sz = 0;
    if (!ctx || !host_clGetContextInfo ||
        host_clGetContextInfo(ctx, CL_CONTEXT_DEVICES_, 0, nullptr, &sz) != CL_SUCCESS ||
        sz < sizeof(cl_device_id))
        return nullptr;
    cl_device_id dev = nullptr;
    size_t count = sz / sizeof(cl_device_id);
    std::vector<cl_device_id> devs;
    if (!tt::try_vec_grow(devs, count)) return nullptr;
    devs.assign(count, nullptr);
    if (host_clGetContextInfo(ctx, CL_CONTEXT_DEVICES_, devs.size() * sizeof(cl_device_id), devs.data(), nullptr) == CL_SUCCESS)
        dev = devs[0];
    return platform_of_device(dev);
}

static cl_platform_id platform_of_kernel(cl_kernel kernel, cl_device_id dev)
{
    if (dev) return platform_of_device(dev);
    constexpr cl_kernel_info CL_KERNEL_CONTEXT_ = 0x1193;
    cl_context ctx = nullptr;
    if (kernel && host_clGetKernelInfo &&
        host_clGetKernelInfo(kernel, CL_KERNEL_CONTEXT_, sizeof(ctx), &ctx, nullptr) == CL_SUCCESS)
        return platform_of_context(ctx);
    return nullptr;
}

/* Additional WINAPI extension thunks (returned via clGetExtensionFunctionAddress*) */

static WINAPI cl_int tt_ext_clIcdGetPlatformIDsKHR(cl_uint num_entries, cl_platform_id *platforms, cl_uint *num_platforms)
{
    return tt_clGetPlatformIDs(num_entries, platforms, num_platforms);
}

static WINAPI cl_int tt_ext_clCreateSubDevicesEXT(cl_device_id in_device, const cl_device_partition_property_ext *props,
                                                  cl_uint num_entries, cl_device_id *out_devices, cl_uint *num_devices)
{
    if (num_devices && !tt_mem_writable(num_devices, sizeof(cl_uint))) return CL_INVALID_VALUE;
    if (out_devices && !tt_probe_write_array(out_devices, num_entries, sizeof(cl_device_id))) return CL_INVALID_VALUE;
    if (!props || !probe_partition_props_ext(props)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(in_device)) return CL_INVALID_DEVICE;
    auto fn = (pfn_clCreateSubDevicesEXT)lookup_plat_ext(platform_of_device(in_device), EXT_CREATE_SUB_DEVICES);
    if (!fn) fn = host_clCreateSubDevicesEXT.load();
    if (!fn) return CL_INVALID_OPERATION;
    cl_uint n = 0;
    cl_int r = fn(in_device, props, num_entries, out_devices, num_devices ? &n : nullptr);
    if (r == CL_SUCCESS && num_devices) (void)tt_poke_copy(num_devices, &n, sizeof(n));
    return r;
}

static WINAPI cl_int tt_ext_clRetainDeviceEXT(cl_device_id device)
{
    cl_ensure_host();
    if (!valid_cl_obj(device)) return CL_INVALID_DEVICE;
    auto fn = (pfn_clRetainDeviceEXT)lookup_plat_ext(platform_of_device(device), EXT_RETAIN_DEVICE);
    if (!fn) fn = host_clRetainDeviceEXT.load();
    if (!fn) return CL_INVALID_OPERATION;
    return fn(device);
}

static WINAPI cl_int tt_ext_clReleaseDeviceEXT(cl_device_id device)
{
    cl_ensure_host();
    if (!valid_cl_obj(device)) return CL_INVALID_DEVICE;
    auto fn = (pfn_clReleaseDeviceEXT)lookup_plat_ext(platform_of_device(device), EXT_RELEASE_DEVICE);
    if (!fn) fn = host_clReleaseDeviceEXT.load();
    if (!fn) return CL_INVALID_OPERATION;
    return fn(device);
}

static WINAPI __attribute__((no_stack_protector)) cl_int tt_ext_clGetGLContextInfoKHR(const cl_context_properties *properties, cl_gl_context_info param_name,
                                                  size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    cl_int prop_err = validate_context_properties(properties);
    if (prop_err != CL_SUCCESS) return prop_err;
    /* WGL/GL context sharing is not bridged onto Linux EGL/GLX ICDs. */
    return CL_INVALID_PROPERTY;
}

static WINAPI cl_event tt_ext_clCreateEventFromGLsyncKHR(cl_context context, cl_GLsync sync, cl_int *errcode_ret)
{
    if (!probe_out_err(errcode_ret)) return nullptr;
    cl_ensure_host();
    if (!valid_cl_obj(context)) { set_err_safe(errcode_ret, CL_INVALID_CONTEXT); return nullptr; }
    auto fn = (pfn_clCreateEventFromGLsyncKHR)lookup_plat_ext(platform_of_context(context), EXT_CREATE_EVENT_GLSYNC);
    if (!fn) fn = host_clCreateEventFromGLsyncKHR.load();
    if (!fn) { set_err_safe(errcode_ret, CL_INVALID_OPERATION); return nullptr; }
    cl_int err = CL_SUCCESS;
    cl_event ev = fn(context, sync, &err);
    set_err_safe(errcode_ret, err);
    return ev;
}

static WINAPI cl_int tt_ext_clGetKernelSubGroupInfoKHR(cl_kernel kernel, cl_device_id device,
                                                       cl_kernel_sub_group_info param_name, size_t input_value_size,
                                                       const void *input_value, size_t param_value_size,
                                                       void *param_value, size_t *param_value_size_ret)
{
    if (!probe_info_out(param_value_size, param_value, param_value_size_ret)) return CL_INVALID_VALUE;
    if (input_value && input_value_size > 0 && !tt_mem_readable(input_value, input_value_size)) return CL_INVALID_VALUE;
    cl_ensure_host();
    if (!valid_cl_obj(kernel)) return CL_INVALID_KERNEL;
    if (device && !valid_cl_obj(device)) return CL_INVALID_DEVICE;
    auto fn = (pfn_clGetKernelSubGroupInfoKHR)lookup_plat_ext(platform_of_kernel(kernel, device), EXT_GET_KERNEL_SUBGROUP);
    if (!fn) fn = host_clGetKernelSubGroupInfoKHR.load();
    if (!fn) return CL_INVALID_OPERATION;
    size_t sz_ret = 0;
    cl_int r = fn(kernel, device, param_name, input_value_size, input_value,
                  param_value_size, param_value, param_value_size_ret ? &sz_ret : nullptr);
    if (r == CL_SUCCESS && param_value_size_ret) (void)tt_poke_copy(param_value_size_ret, &sz_ret, sizeof(sz_ret));
    return r;
}

static WINAPI void *tt_clGetExtensionFunctionAddressForPlatform(cl_platform_id platform, const char *func_name);

namespace {

struct ExtThunkEntry {
    const char *name;
    void       *win_fn;
    void       *host_slot;
    void     *(*load_fn)(void *);
    void      (*bind_fn)(void *, void *);
    uint8_t     plat_ext_id;
};

#define EXT_ENTRY_ID(name, win_fn, pid) { #name, (void *)(win_fn), (void *)&host_##name, AtomicFn<pfn_##name>::load_raw, AtomicFn<pfn_##name>::bind_raw, (pid) }
#define EXT_ENTRY(name, win_fn) EXT_ENTRY_ID(name, win_fn, EXT_NONE)

static const ExtThunkEntry *lookup_known_ext_entry(const char *name)
{
    static const ExtThunkEntry table[] = {
        { "clIcdGetPlatformIDsKHR", (void *)tt_ext_clIcdGetPlatformIDsKHR, nullptr, nullptr, nullptr, EXT_NONE },
        EXT_ENTRY_ID(clCreateSubDevicesEXT,                 tt_ext_clCreateSubDevicesEXT,      EXT_CREATE_SUB_DEVICES),
        EXT_ENTRY_ID(clRetainDeviceEXT,                     tt_ext_clRetainDeviceEXT,          EXT_RETAIN_DEVICE),
        EXT_ENTRY_ID(clReleaseDeviceEXT,                    tt_ext_clReleaseDeviceEXT,         EXT_RELEASE_DEVICE),
        EXT_ENTRY(clGetGLContextInfoKHR,                    tt_ext_clGetGLContextInfoKHR),
        EXT_ENTRY_ID(clCreateEventFromGLsyncKHR,            tt_ext_clCreateEventFromGLsyncKHR, EXT_CREATE_EVENT_GLSYNC),
        EXT_ENTRY_ID(clGetKernelSubGroupInfoKHR,            tt_ext_clGetKernelSubGroupInfoKHR, EXT_GET_KERNEL_SUBGROUP),
        EXT_ENTRY(clCreateFromGLBuffer,                     tt_clCreateFromGLBuffer),
        EXT_ENTRY(clCreateFromGLRenderbuffer,               tt_clCreateFromGLRenderbuffer),
        EXT_ENTRY(clCreateFromGLTexture,                    tt_clCreateFromGLTexture),
        EXT_ENTRY(clCreateFromGLTexture2D,                  tt_clCreateFromGLTexture2D),
        EXT_ENTRY(clCreateFromGLTexture3D,                  tt_clCreateFromGLTexture3D),
        EXT_ENTRY(clGetGLObjectInfo,                        tt_clGetGLObjectInfo),
        EXT_ENTRY(clGetGLTextureInfo,                       tt_clGetGLTextureInfo),
        EXT_ENTRY(clEnqueueAcquireGLObjects,                tt_clEnqueueAcquireGLObjects),
        EXT_ENTRY(clEnqueueReleaseGLObjects,                tt_clEnqueueReleaseGLObjects),
        EXT_ENTRY(clGetExtensionFunctionAddressForPlatform, tt_clGetExtensionFunctionAddressForPlatform),
        EXT_ENTRY(clCreateSubDevices,                       tt_clCreateSubDevices),
        EXT_ENTRY(clRetainDevice,                           tt_clRetainDevice),
        EXT_ENTRY(clReleaseDevice,                          tt_clReleaseDevice),
        EXT_ENTRY(clCreateImage,                            tt_clCreateImage),
        EXT_ENTRY(clCreateProgramWithBuiltInKernels,        tt_clCreateProgramWithBuiltInKernels),
        EXT_ENTRY(clCompileProgram,                         tt_clCompileProgram),
        EXT_ENTRY(clLinkProgram,                            tt_clLinkProgram),
        EXT_ENTRY(clUnloadPlatformCompiler,                 tt_clUnloadPlatformCompiler),
        EXT_ENTRY(clGetKernelArgInfo,                       tt_clGetKernelArgInfo),
        EXT_ENTRY(clEnqueueFillBuffer,                      tt_clEnqueueFillBuffer),
        EXT_ENTRY(clEnqueueFillImage,                       tt_clEnqueueFillImage),
        EXT_ENTRY(clEnqueueMigrateMemObjects,               tt_clEnqueueMigrateMemObjects),
        EXT_ENTRY(clEnqueueMarkerWithWaitList,              tt_clEnqueueMarkerWithWaitList),
        EXT_ENTRY(clEnqueueBarrierWithWaitList,             tt_clEnqueueBarrierWithWaitList),
        EXT_ENTRY(clCreateCommandQueueWithProperties,       tt_clCreateCommandQueueWithProperties),
        EXT_ENTRY(clCreatePipe,                             tt_clCreatePipe),
        EXT_ENTRY(clGetPipeInfo,                            tt_clGetPipeInfo),
        EXT_ENTRY(clSVMAlloc,                               tt_clSVMAlloc),
        EXT_ENTRY(clSVMFree,                                tt_clSVMFree),
        EXT_ENTRY(clEnqueueSVMFree,                         tt_clEnqueueSVMFree),
        EXT_ENTRY(clEnqueueSVMMemcpy,                       tt_clEnqueueSVMMemcpy),
        EXT_ENTRY(clEnqueueSVMMemFill,                      tt_clEnqueueSVMMemFill),
        EXT_ENTRY(clEnqueueSVMMap,                          tt_clEnqueueSVMMap),
        EXT_ENTRY(clEnqueueSVMUnmap,                        tt_clEnqueueSVMUnmap),
        EXT_ENTRY(clCreateSamplerWithProperties,            tt_clCreateSamplerWithProperties),
        EXT_ENTRY(clSetKernelArgSVMPointer,                 tt_clSetKernelArgSVMPointer),
        EXT_ENTRY(clSetKernelExecInfo,                      tt_clSetKernelExecInfo),
        EXT_ENTRY(clSetDefaultDeviceCommandQueue,           tt_clSetDefaultDeviceCommandQueue),
        EXT_ENTRY(clGetDeviceAndHostTimer,                  tt_clGetDeviceAndHostTimer),
        EXT_ENTRY(clGetHostTimer,                           tt_clGetHostTimer),
        EXT_ENTRY(clCreateProgramWithIL,                    tt_clCreateProgramWithIL),
        EXT_ENTRY(clCloneKernel,                            tt_clCloneKernel),
        EXT_ENTRY(clGetKernelSubGroupInfo,                  tt_clGetKernelSubGroupInfo),
        EXT_ENTRY(clEnqueueSVMMigrateMem,                   tt_clEnqueueSVMMigrateMem),
        EXT_ENTRY(clSetProgramReleaseCallback,              tt_clSetProgramReleaseCallback),
        EXT_ENTRY(clSetProgramSpecializationConstant,       tt_clSetProgramSpecializationConstant),
        EXT_ENTRY(clCreateBufferWithProperties,             tt_clCreateBufferWithProperties),
        EXT_ENTRY(clCreateImageWithProperties,              tt_clCreateImageWithProperties),
        EXT_ENTRY(clSetContextDestructorCallback,           tt_clSetContextDestructorCallback),
    };
    for (const auto &e : table) {
        if (!strcmp(name, e.name)) return &e;
    }
    return nullptr;
}

#undef EXT_ENTRY
#undef EXT_ENTRY_ID

} /* anonymous namespace */

static WINAPI void *tt_clGetExtensionFunctionAddress(const char *func_name)
{
    size_t len = 0;
    if (!func_name || !tt_safe_strnlen(func_name, 1, 256, &len) || len == 0 || len >= 256)
        return nullptr;

    char name[256];
    if (!tt_probe_peek_copy(name, func_name, len)) return nullptr;
    name[len] = '\0';
    const ExtThunkEntry *entry = lookup_known_ext_entry(name);
    if (!entry) return nullptr; /* Never expose raw SysV host pointers to guest PE code */

    /* clIcdGetPlatformIDsKHR is always implemented by our ICD loader bridge. */
    if (!entry->host_slot) return entry->win_fn;

    cl_ensure_host();
    if (!cl_lib) return nullptr;
    void *host_fn = entry->load_fn(entry->host_slot);
    if (!host_fn && host_clGetExtensionFunctionAddress)
        host_fn = host_clGetExtensionFunctionAddress(name);
    if (!host_fn)
        host_fn = dlsym(cl_lib, name);
    if (!host_fn) return nullptr;
    entry->bind_fn(entry->host_slot, host_fn);
    return entry->win_fn;
}

static WINAPI void *tt_clGetExtensionFunctionAddressForPlatform(cl_platform_id platform, const char *func_name)
{
    size_t len = 0;
    if (!func_name || !tt_safe_strnlen(func_name, 1, 256, &len) || len == 0 || len >= 256)
        return nullptr;
    if (!valid_cl_obj(platform))
        return nullptr;

    char name[256];
    if (!tt_probe_peek_copy(name, func_name, len)) return nullptr;
    name[len] = '\0';
    const ExtThunkEntry *entry = lookup_known_ext_entry(name);
    if (!entry) return nullptr; /* Never expose raw SysV host pointers to guest PE code */

    /* clIcdGetPlatformIDsKHR is always implemented by our ICD loader bridge. */
    if (!entry->host_slot) return entry->win_fn;

    cl_ensure_host();
    if (!host_clGetExtensionFunctionAddressForPlatform)
        return nullptr;
    void *plat_fn = host_clGetExtensionFunctionAddressForPlatform(platform, name);
    if (!plat_fn) return nullptr;

    /* Per-platform EXT/KHR thunks dispatch via per-platform table so multi-ICD loaders
     * never misdispatch Platform B into Platform A's vendor-private pointer. */
    if (entry->plat_ext_id != EXT_NONE) {
        if (!record_plat_ext(platform, entry->plat_ext_id, plat_fn)) return nullptr;
        return entry->win_fn;
    }

    /* Core/GL slots must hold only an ICD-loader-dispatched symbol from libOpenCL.so.1. */
    if (entry->load_fn(entry->host_slot))
        return entry->win_fn;
    void *icd_fn = cl_lib ? dlsym(cl_lib, name) : nullptr;
    if (icd_fn) {
        entry->bind_fn(entry->host_slot, icd_fn);
        return entry->win_fn;
    }
    return nullptr;
}

/* ==================================================================
 *  Export table (opencl.dll — 98 Wine/OpenCL 1.2 + 25 OpenCL 2.0-3.0 = 123 exports)
 * ================================================================== */

TT_EXPORTS("opencl", opencl_exports,
    /* OpenCL 1.0 - 1.2 core + GL interop (all 98 Wine opencl.spec exports) */
    TT_X(clBuildProgram),
    TT_X(clCompileProgram),
    TT_X(clCreateBuffer),
    TT_X(clCreateCommandQueue),
    TT_X(clCreateContext),
    TT_X(clCreateContextFromType),
    TT_X(clCreateFromGLBuffer),
    TT_X(clCreateFromGLRenderbuffer),
    TT_X(clCreateFromGLTexture),
    TT_X(clCreateFromGLTexture2D),
    TT_X(clCreateFromGLTexture3D),
    TT_X(clCreateImage),
    TT_X(clCreateImage2D),
    TT_X(clCreateImage3D),
    TT_X(clCreateKernel),
    TT_X(clCreateKernelsInProgram),
    TT_X(clCreateProgramWithBinary),
    TT_X(clCreateProgramWithBuiltInKernels),
    TT_X(clCreateProgramWithSource),
    TT_X(clCreateSampler),
    TT_X(clCreateSubBuffer),
    TT_X(clCreateSubDevices),
    TT_X(clCreateUserEvent),
    TT_X(clEnqueueAcquireGLObjects),
    TT_X(clEnqueueBarrier),
    TT_X(clEnqueueBarrierWithWaitList),
    TT_X(clEnqueueCopyBuffer),
    TT_X(clEnqueueCopyBufferRect),
    TT_X(clEnqueueCopyBufferToImage),
    TT_X(clEnqueueCopyImage),
    TT_X(clEnqueueCopyImageToBuffer),
    TT_X(clEnqueueFillBuffer),
    TT_X(clEnqueueFillImage),
    TT_X(clEnqueueMapBuffer),
    TT_X(clEnqueueMapImage),
    TT_X(clEnqueueMarker),
    TT_X(clEnqueueMarkerWithWaitList),
    TT_X(clEnqueueMigrateMemObjects),
    TT_X(clEnqueueNDRangeKernel),
    TT_X(clEnqueueNativeKernel),
    TT_X(clEnqueueReadBuffer),
    TT_X(clEnqueueReadBufferRect),
    TT_X(clEnqueueReadImage),
    TT_X(clEnqueueReleaseGLObjects),
    TT_X(clEnqueueTask),
    TT_X(clEnqueueUnmapMemObject),
    TT_X(clEnqueueWaitForEvents),
    TT_X(clEnqueueWriteBuffer),
    TT_X(clEnqueueWriteBufferRect),
    TT_X(clEnqueueWriteImage),
    TT_X(clFinish),
    TT_X(clFlush),
    TT_X(clGetCommandQueueInfo),
    TT_X(clGetContextInfo),
    TT_X(clGetDeviceIDs),
    TT_X(clGetDeviceInfo),
    TT_X(clGetEventInfo),
    TT_X(clGetEventProfilingInfo),
    TT_X(clGetExtensionFunctionAddress),
    TT_X(clGetExtensionFunctionAddressForPlatform),
    TT_X(clGetGLObjectInfo),
    TT_X(clGetGLTextureInfo),
    TT_X(clGetImageInfo),
    TT_X(clGetKernelArgInfo),
    TT_X(clGetKernelInfo),
    TT_X(clGetKernelWorkGroupInfo),
    TT_X(clGetMemObjectInfo),
    TT_X(clGetPlatformIDs),
    TT_X(clGetPlatformInfo),
    TT_X(clGetProgramBuildInfo),
    TT_X(clGetProgramInfo),
    TT_X(clGetSamplerInfo),
    TT_X(clGetSupportedImageFormats),
    TT_X(clLinkProgram),
    TT_X(clReleaseCommandQueue),
    TT_X(clReleaseContext),
    TT_X(clReleaseDevice),
    TT_X(clReleaseEvent),
    TT_X(clReleaseKernel),
    TT_X(clReleaseMemObject),
    TT_X(clReleaseProgram),
    TT_X(clReleaseSampler),
    TT_X(clRetainCommandQueue),
    TT_X(clRetainContext),
    TT_X(clRetainDevice),
    TT_X(clRetainEvent),
    TT_X(clRetainKernel),
    TT_X(clRetainMemObject),
    TT_X(clRetainProgram),
    TT_X(clRetainSampler),
    TT_X(clSetCommandQueueProperty),
    TT_X(clSetEventCallback),
    TT_X(clSetKernelArg),
    TT_X(clSetMemObjectDestructorCallback),
    TT_X(clSetUserEventStatus),
    TT_X(clUnloadCompiler),
    TT_X(clUnloadPlatformCompiler),
    TT_X(clWaitForEvents),
    /* OpenCL 2.0 - 3.0 core APIs */
    TT_X(clCreateCommandQueueWithProperties),
    TT_X(clCreatePipe),
    TT_X(clGetPipeInfo),
    TT_X(clSVMAlloc),
    TT_X(clSVMFree),
    TT_X(clCreateSamplerWithProperties),
    TT_X(clSetKernelArgSVMPointer),
    TT_X(clSetKernelExecInfo),
    TT_X(clEnqueueSVMFree),
    TT_X(clEnqueueSVMMemcpy),
    TT_X(clEnqueueSVMMemFill),
    TT_X(clEnqueueSVMMap),
    TT_X(clEnqueueSVMUnmap),
    TT_X(clSetDefaultDeviceCommandQueue),
    TT_X(clGetDeviceAndHostTimer),
    TT_X(clGetHostTimer),
    TT_X(clCreateProgramWithIL),
    TT_X(clCloneKernel),
    TT_X(clGetKernelSubGroupInfo),
    TT_X(clEnqueueSVMMigrateMem),
    TT_X(clSetProgramReleaseCallback),
    TT_X(clSetProgramSpecializationConstant),
    TT_X(clCreateBufferWithProperties),
    TT_X(clCreateImageWithProperties),
    TT_X(clSetContextDestructorCallback))
