/*
 * CUDA Driver API passthrough bridge (nvcuda.dll -> host Linux libcuda.so.1)
 *
 * Bridges core CUDA Driver API v1/v2 entry points from Windows ABI
 * (MS x64 ABI / i386 __stdcall) to host Linux SysV libcuda.so.1.
 *
 * Safety & ABI invariants:
 *   - Lazy pthread_once dlopen("libcuda.so.1", RTLD_LAZY | RTLD_LOCAL).
 *   - When libcuda.so.1 is absent (headless / AMD / Intel GPU), honestly returns
 *     CUDA_ERROR_NO_DEVICE / CUDA_ERROR_NOT_INITIALIZED / CUDA_ERROR_INVALID_VALUE
 *     — NEVER fakes an NVIDIA GPU.
 *   - cuGetProcAddress / cuGetProcAddress_v2 NEVER expose raw SysV host pointers;
 *     only Titania WINAPI thunks from the allowlist table are returned.
 *   - All untrusted guest pointers/buffers/strings are probed off-lock before
 *     calling host libcuda.so.1 and read/written alignment-safely via memcpy.
 *   - CUdeviceptr / size_t match Windows 64-bit vs 32-bit pointer width; legacy
 *     v1 32-bit entry points convert safely to/from host v2 symbols when needed.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include <atomic>
#include <memory>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <climits>
#include <vector>

extern void tt_set_driver_exe_name(void); /* opengl.cpp */
extern "C" void tt_nostop_refresh(void);

namespace {

/* ---- CUDA Driver API ABI types ---- */

typedef int32_t   CUresult;
typedef int32_t   CUdevice;
typedef uintptr_t CUdeviceptr;
typedef uint32_t  CUdeviceptr_v1;
typedef uint64_t  cuuint64_t;
typedef uint32_t  cuuint32_t;

typedef struct CUctx_st    *CUcontext;
typedef struct CUmod_st    *CUmodule;
typedef struct CUfunc_st   *CUfunction;
typedef struct CUstream_st *CUstream;
typedef struct CUevent_st  *CUevent;

struct CUuuid {
    char bytes[16];
};
static_assert(sizeof(CUuuid) == 16, "CUuuid ABI size");

/* ---- CUDA error & proc-address constants ---- */

constexpr CUresult CUDA_SUCCESS                             = 0;
constexpr CUresult CUDA_ERROR_INVALID_VALUE                 = 1;
constexpr CUresult CUDA_ERROR_OUT_OF_MEMORY                 = 2;
constexpr CUresult CUDA_ERROR_NOT_INITIALIZED               = 3;
constexpr CUresult CUDA_ERROR_DEINITIALIZED                 = 4;
constexpr CUresult CUDA_ERROR_NO_DEVICE                     = 100;
constexpr CUresult CUDA_ERROR_INVALID_DEVICE                = 101;
constexpr CUresult CUDA_ERROR_INVALID_IMAGE                 = 200;
constexpr CUresult CUDA_ERROR_INVALID_CONTEXT               = 201;
constexpr CUresult CUDA_ERROR_CONTEXT_ALREADY_CURRENT       = 202;
constexpr CUresult CUDA_ERROR_MAP_FAILED                    = 205;
constexpr CUresult CUDA_ERROR_UNMAP_FAILED                  = 206;
constexpr CUresult CUDA_ERROR_ARRAY_IS_MAPPED               = 207;
constexpr CUresult CUDA_ERROR_ALREADY_MAPPED                = 208;
constexpr CUresult CUDA_ERROR_NO_BINARY_FOR_GPU             = 209;
constexpr CUresult CUDA_ERROR_ALREADY_ACQUIRED              = 210;
constexpr CUresult CUDA_ERROR_NOT_MAPPED                    = 211;
constexpr CUresult CUDA_ERROR_NOT_MAPPED_AS_ARRAY           = 212;
constexpr CUresult CUDA_ERROR_NOT_MAPPED_AS_POINTER         = 213;
constexpr CUresult CUDA_ERROR_ECC_UNCORRECTABLE             = 214;
constexpr CUresult CUDA_ERROR_UNSUPPORTED_LIMIT             = 215;
constexpr CUresult CUDA_ERROR_CONTEXT_ALREADY_IN_USE        = 216;
constexpr CUresult CUDA_ERROR_PEER_ACCESS_UNSUPPORTED       = 217;
constexpr CUresult CUDA_ERROR_INVALID_PTX                   = 218;
constexpr CUresult CUDA_ERROR_INVALID_GRAPHICS_CONTEXT      = 219;
constexpr CUresult CUDA_ERROR_INVALID_SOURCE                = 300;
constexpr CUresult CUDA_ERROR_FILE_NOT_FOUND                = 301;
constexpr CUresult CUDA_ERROR_SHARED_OBJECT_SYMBOL_NOT_FOUND = 302;
constexpr CUresult CUDA_ERROR_SHARED_OBJECT_INIT_FAILED     = 303;
constexpr CUresult CUDA_ERROR_OPERATING_SYSTEM              = 304;
constexpr CUresult CUDA_ERROR_INVALID_HANDLE                = 400;
constexpr CUresult CUDA_ERROR_ILLEGAL_STATE                 = 401;
constexpr CUresult CUDA_ERROR_NOT_FOUND                     = 500;
constexpr CUresult CUDA_ERROR_NOT_READY                     = 600;
constexpr CUresult CUDA_ERROR_ILLEGAL_ADDRESS               = 700;
constexpr CUresult CUDA_ERROR_LAUNCH_OUT_OF_RESOURCES       = 701;
constexpr CUresult CUDA_ERROR_LAUNCH_TIMEOUT                = 702;
constexpr CUresult CUDA_ERROR_LAUNCH_INCOMPATIBLE_TEXTURING = 703;
constexpr CUresult CUDA_ERROR_MISALIGNED_ADDRESS            = 716;
constexpr CUresult CUDA_ERROR_INVALID_ADDRESS_SPACE         = 717;
constexpr CUresult CUDA_ERROR_INVALID_PC                    = 718;
constexpr CUresult CUDA_ERROR_LAUNCH_FAILED                 = 719;
constexpr CUresult CUDA_ERROR_NOT_PERMITTED                 = 800;
constexpr CUresult CUDA_ERROR_NOT_SUPPORTED                 = 801;
constexpr CUresult CUDA_ERROR_SYSTEM_NOT_READY              = 802;
constexpr CUresult CUDA_ERROR_SYSTEM_DRIVER_MISMATCH        = 803;
constexpr CUresult CUDA_ERROR_COMPAT_NOT_SUPPORTED_ON_DEVICE = 804;
constexpr CUresult CUDA_ERROR_UNKNOWN                       = 999;

constexpr int32_t CU_GET_PROC_ADDRESS_SUCCESS               = 0;
constexpr int32_t CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND      = 1;
constexpr int32_t CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT = 2;

constexpr cuuint64_t CU_GET_PROC_ADDRESS_VALID_FLAGS = 0x3ULL; /* LEGACY_STREAM | PER_THREAD_DEFAULT_STREAM */

/* ---- Built-in CUDA error name / description tables ---- */

struct CuErrorInfo {
    CUresult    code;
    const char *name;
    const char *desc;
};

static const CuErrorInfo *lookup_cu_error(CUresult err)
{
    static const CuErrorInfo table[] = {
        { CUDA_SUCCESS,                              "CUDA_SUCCESS",                              "no error" },
        { CUDA_ERROR_INVALID_VALUE,                  "CUDA_ERROR_INVALID_VALUE",                  "invalid argument" },
        { CUDA_ERROR_OUT_OF_MEMORY,                  "CUDA_ERROR_OUT_OF_MEMORY",                  "out of memory" },
        { CUDA_ERROR_NOT_INITIALIZED,                "CUDA_ERROR_NOT_INITIALIZED",                "initialization error" },
        { CUDA_ERROR_DEINITIALIZED,                  "CUDA_ERROR_DEINITIALIZED",                  "driver shutting down" },
        { CUDA_ERROR_NO_DEVICE,                      "CUDA_ERROR_NO_DEVICE",                      "no CUDA-capable device is detected" },
        { CUDA_ERROR_INVALID_DEVICE,                 "CUDA_ERROR_INVALID_DEVICE",                 "invalid device ordinal" },
        { CUDA_ERROR_INVALID_IMAGE,                  "CUDA_ERROR_INVALID_IMAGE",                  "device kernel image is invalid" },
        { CUDA_ERROR_INVALID_CONTEXT,                "CUDA_ERROR_INVALID_CONTEXT",                "invalid device context" },
        { CUDA_ERROR_CONTEXT_ALREADY_CURRENT,        "CUDA_ERROR_CONTEXT_ALREADY_CURRENT",        "context already current" },
        { CUDA_ERROR_MAP_FAILED,                     "CUDA_ERROR_MAP_FAILED",                     "mapping of buffer object failed" },
        { CUDA_ERROR_UNMAP_FAILED,                   "CUDA_ERROR_UNMAP_FAILED",                   "unmapping of buffer object failed" },
        { CUDA_ERROR_ARRAY_IS_MAPPED,                "CUDA_ERROR_ARRAY_IS_MAPPED",                "array is mapped" },
        { CUDA_ERROR_ALREADY_MAPPED,                 "CUDA_ERROR_ALREADY_MAPPED",                 "resource already mapped" },
        { CUDA_ERROR_NO_BINARY_FOR_GPU,              "CUDA_ERROR_NO_BINARY_FOR_GPU",              "no kernel image is available for execution on the device" },
        { CUDA_ERROR_ALREADY_ACQUIRED,               "CUDA_ERROR_ALREADY_ACQUIRED",               "resource already acquired" },
        { CUDA_ERROR_NOT_MAPPED,                     "CUDA_ERROR_NOT_MAPPED",                     "resource not mapped" },
        { CUDA_ERROR_NOT_MAPPED_AS_ARRAY,            "CUDA_ERROR_NOT_MAPPED_AS_ARRAY",            "resource not mapped as array" },
        { CUDA_ERROR_NOT_MAPPED_AS_POINTER,          "CUDA_ERROR_NOT_MAPPED_AS_POINTER",          "resource not mapped as pointer" },
        { CUDA_ERROR_ECC_UNCORRECTABLE,              "CUDA_ERROR_ECC_UNCORRECTABLE",              "uncorrectable ECC error encountered" },
        { CUDA_ERROR_UNSUPPORTED_LIMIT,              "CUDA_ERROR_UNSUPPORTED_LIMIT",              "limit is not supported on this architecture" },
        { CUDA_ERROR_CONTEXT_ALREADY_IN_USE,         "CUDA_ERROR_CONTEXT_ALREADY_IN_USE",         "exclusive-thread device already in use by a different thread" },
        { CUDA_ERROR_PEER_ACCESS_UNSUPPORTED,        "CUDA_ERROR_PEER_ACCESS_UNSUPPORTED",        "peer access is not supported between these two devices" },
        { CUDA_ERROR_INVALID_PTX,                    "CUDA_ERROR_INVALID_PTX",                    "a PTX JIT compilation failed" },
        { CUDA_ERROR_INVALID_GRAPHICS_CONTEXT,       "CUDA_ERROR_INVALID_GRAPHICS_CONTEXT",       "invalid OpenGL or DirectX context" },
        { CUDA_ERROR_INVALID_SOURCE,                 "CUDA_ERROR_INVALID_SOURCE",                 "device kernel image is invalid" },
        { CUDA_ERROR_FILE_NOT_FOUND,                 "CUDA_ERROR_FILE_NOT_FOUND",                 "file not found" },
        { CUDA_ERROR_SHARED_OBJECT_SYMBOL_NOT_FOUND, "CUDA_ERROR_SHARED_OBJECT_SYMBOL_NOT_FOUND", "shared object symbol not found" },
        { CUDA_ERROR_SHARED_OBJECT_INIT_FAILED,      "CUDA_ERROR_SHARED_OBJECT_INIT_FAILED",      "shared object initialization failed" },
        { CUDA_ERROR_OPERATING_SYSTEM,               "CUDA_ERROR_OPERATING_SYSTEM",               "OS call failed or operation not supported on this OS" },
        { CUDA_ERROR_INVALID_HANDLE,                 "CUDA_ERROR_INVALID_HANDLE",                 "invalid resource handle" },
        { CUDA_ERROR_ILLEGAL_STATE,                  "CUDA_ERROR_ILLEGAL_STATE",                  "the operation cannot be performed in the present state" },
        { CUDA_ERROR_NOT_FOUND,                      "CUDA_ERROR_NOT_FOUND",                      "named symbol not found" },
        { CUDA_ERROR_NOT_READY,                      "CUDA_ERROR_NOT_READY",                      "device not ready" },
        { CUDA_ERROR_ILLEGAL_ADDRESS,                "CUDA_ERROR_ILLEGAL_ADDRESS",                "an illegal memory access was encountered" },
        { CUDA_ERROR_LAUNCH_OUT_OF_RESOURCES,        "CUDA_ERROR_LAUNCH_OUT_OF_RESOURCES",        "too many resources requested for launch" },
        { CUDA_ERROR_LAUNCH_TIMEOUT,                 "CUDA_ERROR_LAUNCH_TIMEOUT",                 "the launch timed out and was terminated" },
        { CUDA_ERROR_LAUNCH_INCOMPATIBLE_TEXTURING,  "CUDA_ERROR_LAUNCH_INCOMPATIBLE_TEXTURING",  "launch uses incompatible texturing mode" },
        { CUDA_ERROR_MISALIGNED_ADDRESS,             "CUDA_ERROR_MISALIGNED_ADDRESS",             "misaligned address" },
        { CUDA_ERROR_INVALID_ADDRESS_SPACE,          "CUDA_ERROR_INVALID_ADDRESS_SPACE",          "operation not supported on global/shared address space" },
        { CUDA_ERROR_INVALID_PC,                     "CUDA_ERROR_INVALID_PC",                     "invalid program counter" },
        { CUDA_ERROR_LAUNCH_FAILED,                  "CUDA_ERROR_LAUNCH_FAILED",                  "unspecified launch failure" },
        { CUDA_ERROR_NOT_PERMITTED,                  "CUDA_ERROR_NOT_PERMITTED",                  "operation not permitted" },
        { CUDA_ERROR_NOT_SUPPORTED,                  "CUDA_ERROR_NOT_SUPPORTED",                  "operation not supported" },
        { CUDA_ERROR_SYSTEM_NOT_READY,               "CUDA_ERROR_SYSTEM_NOT_READY",               "system not yet initialized" },
        { CUDA_ERROR_SYSTEM_DRIVER_MISMATCH,         "CUDA_ERROR_SYSTEM_DRIVER_MISMATCH",         "system has unsupported display driver / cuda driver combination" },
        { CUDA_ERROR_COMPAT_NOT_SUPPORTED_ON_DEVICE, "CUDA_ERROR_COMPAT_NOT_SUPPORTED_ON_DEVICE", "forward compatibility was attempted on non supported HW" },
        { CUDA_ERROR_UNKNOWN,                        "CUDA_ERROR_UNKNOWN",                        "unknown error" },
    };
    for (const auto &e : table) {
        if (e.code == err) return &e;
    }
    return nullptr;
}

/* ---- Host libcuda.so.1 lazy loader ---- */

pthread_once_t g_cu_init_once = PTHREAD_ONCE_INIT;
void *g_cu_lib = nullptr;

#define CU_HOST_SYM(name, args) typedef CUresult (*pfn_##name) args; pfn_##name host_##name = nullptr;

CU_HOST_SYM(cuInit, (unsigned int))
CU_HOST_SYM(cuDriverGetVersion, (int *))
CU_HOST_SYM(cuGetErrorName, (CUresult, const char **))
CU_HOST_SYM(cuGetErrorString, (CUresult, const char **))

CU_HOST_SYM(cuDeviceGetCount, (int *))
CU_HOST_SYM(cuDeviceGet, (CUdevice *, int))
CU_HOST_SYM(cuDeviceGetName, (char *, int, CUdevice))
CU_HOST_SYM(cuDeviceGetUuid, (CUuuid *, CUdevice))
CU_HOST_SYM(cuDeviceGetUuid_v2, (CUuuid *, CUdevice))
CU_HOST_SYM(cuDeviceTotalMem_v2, (size_t *, CUdevice))
CU_HOST_SYM(cuDeviceGetAttribute, (int *, int, CUdevice))
CU_HOST_SYM(cuDevicePrimaryCtxRetain, (CUcontext *, CUdevice))
CU_HOST_SYM(cuDevicePrimaryCtxRelease_v2, (CUdevice))
CU_HOST_SYM(cuDevicePrimaryCtxGetState, (CUdevice, unsigned int *, int *))
CU_HOST_SYM(cuDevicePrimaryCtxReset_v2, (CUdevice))
CU_HOST_SYM(cuDevicePrimaryCtxSetFlags_v2, (CUdevice, unsigned int))

CU_HOST_SYM(cuCtxCreate_v2, (CUcontext *, unsigned int, CUdevice))
CU_HOST_SYM(cuCtxDestroy_v2, (CUcontext))
CU_HOST_SYM(cuCtxPushCurrent_v2, (CUcontext))
CU_HOST_SYM(cuCtxPopCurrent_v2, (CUcontext *))
CU_HOST_SYM(cuCtxGetCurrent, (CUcontext *))
CU_HOST_SYM(cuCtxSetCurrent, (CUcontext))
CU_HOST_SYM(cuCtxGetDevice, (CUdevice *))
CU_HOST_SYM(cuCtxSynchronize, (void))

CU_HOST_SYM(cuMemAlloc_v2, (CUdeviceptr *, size_t))
CU_HOST_SYM(cuMemFree_v2, (CUdeviceptr))
CU_HOST_SYM(cuMemAllocHost_v2, (void **, size_t))
CU_HOST_SYM(cuMemFreeHost, (void *))
CU_HOST_SYM(cuMemHostAlloc, (void **, size_t, unsigned int))
CU_HOST_SYM(cuMemcpy, (CUdeviceptr, CUdeviceptr, size_t))
CU_HOST_SYM(cuMemcpyAsync, (CUdeviceptr, CUdeviceptr, size_t, CUstream))
CU_HOST_SYM(cuMemcpyHtoD_v2, (CUdeviceptr, const void *, size_t))
CU_HOST_SYM(cuMemcpyDtoH_v2, (void *, CUdeviceptr, size_t))
CU_HOST_SYM(cuMemcpyDtoD_v2, (CUdeviceptr, CUdeviceptr, size_t))
CU_HOST_SYM(cuMemcpyHtoDAsync_v2, (CUdeviceptr, const void *, size_t, CUstream))
CU_HOST_SYM(cuMemcpyDtoHAsync_v2, (void *, CUdeviceptr, size_t, CUstream))
CU_HOST_SYM(cuMemcpyDtoDAsync_v2, (CUdeviceptr, CUdeviceptr, size_t, CUstream))
CU_HOST_SYM(cuMemsetD8_v2, (CUdeviceptr, unsigned char, size_t))
CU_HOST_SYM(cuMemsetD32_v2, (CUdeviceptr, unsigned int, size_t))
CU_HOST_SYM(cuMemGetInfo_v2, (size_t *, size_t *))

CU_HOST_SYM(cuModuleLoad, (CUmodule *, const char *))
CU_HOST_SYM(cuModuleLoadData, (CUmodule *, const void *))
CU_HOST_SYM(cuModuleLoadDataEx, (CUmodule *, const void *, unsigned int, int *, void **))
CU_HOST_SYM(cuModuleUnload, (CUmodule))
CU_HOST_SYM(cuModuleGetFunction, (CUfunction *, CUmodule, const char *))
CU_HOST_SYM(cuModuleGetGlobal_v2, (CUdeviceptr *, size_t *, CUmodule, const char *))
CU_HOST_SYM(cuLaunchKernel, (CUfunction, unsigned int, unsigned int, unsigned int,
                             unsigned int, unsigned int, unsigned int,
                             unsigned int, CUstream, void **, void **))

CU_HOST_SYM(cuStreamCreate, (CUstream *, unsigned int))
CU_HOST_SYM(cuStreamCreateWithPriority, (CUstream *, unsigned int, int))
CU_HOST_SYM(cuStreamDestroy_v2, (CUstream))
CU_HOST_SYM(cuStreamSynchronize, (CUstream))
CU_HOST_SYM(cuStreamQuery, (CUstream))
CU_HOST_SYM(cuStreamWaitEvent, (CUstream, CUevent, unsigned int))

CU_HOST_SYM(cuEventCreate, (CUevent *, unsigned int))
CU_HOST_SYM(cuEventDestroy_v2, (CUevent))
CU_HOST_SYM(cuEventRecord, (CUevent, CUstream))
CU_HOST_SYM(cuEventSynchronize, (CUevent))
CU_HOST_SYM(cuEventQuery, (CUevent))
CU_HOST_SYM(cuEventElapsedTime, (float *, CUevent, CUevent))

#undef CU_HOST_SYM

static void cu_load_host_impl(void)
{
    tt_set_driver_exe_name();
    g_cu_lib = dlopen("libcuda.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!g_cu_lib) g_cu_lib = dlopen("libcuda.so", RTLD_LAZY | RTLD_LOCAL);
    if (!g_cu_lib) {
        TT_TRACE("nvcuda: host libcuda.so.1 not available (%s)\n", dlerror());
        return;
    }
    tt_nostop_refresh();

#define LOAD_CU(name) host_##name = (pfn_##name)dlsym(g_cu_lib, #name)
#define LOAD_CU_FALLBACK(name, fallback) do { \
    host_##name = (pfn_##name)dlsym(g_cu_lib, #name); \
    if (!host_##name) host_##name = (pfn_##name)dlsym(g_cu_lib, #fallback); \
} while (0)

    LOAD_CU(cuInit);
    LOAD_CU(cuDriverGetVersion);
    LOAD_CU(cuGetErrorName);
    LOAD_CU(cuGetErrorString);

    LOAD_CU(cuDeviceGetCount);
    LOAD_CU(cuDeviceGet);
    LOAD_CU(cuDeviceGetName);
    LOAD_CU(cuDeviceGetUuid);
    LOAD_CU_FALLBACK(cuDeviceGetUuid_v2, cuDeviceGetUuid);
    LOAD_CU_FALLBACK(cuDeviceTotalMem_v2, cuDeviceTotalMem);
    LOAD_CU(cuDeviceGetAttribute);
    LOAD_CU(cuDevicePrimaryCtxRetain);
    LOAD_CU_FALLBACK(cuDevicePrimaryCtxRelease_v2, cuDevicePrimaryCtxRelease);
    LOAD_CU(cuDevicePrimaryCtxGetState);
    LOAD_CU_FALLBACK(cuDevicePrimaryCtxReset_v2, cuDevicePrimaryCtxReset);
    LOAD_CU_FALLBACK(cuDevicePrimaryCtxSetFlags_v2, cuDevicePrimaryCtxSetFlags);

    LOAD_CU_FALLBACK(cuCtxCreate_v2, cuCtxCreate);
    LOAD_CU_FALLBACK(cuCtxDestroy_v2, cuCtxDestroy);
    LOAD_CU_FALLBACK(cuCtxPushCurrent_v2, cuCtxPushCurrent);
    LOAD_CU_FALLBACK(cuCtxPopCurrent_v2, cuCtxPopCurrent);
    LOAD_CU(cuCtxGetCurrent);
    LOAD_CU(cuCtxSetCurrent);
    LOAD_CU(cuCtxGetDevice);
    LOAD_CU(cuCtxSynchronize);

    LOAD_CU_FALLBACK(cuMemAlloc_v2, cuMemAlloc);
    LOAD_CU_FALLBACK(cuMemFree_v2, cuMemFree);
    LOAD_CU_FALLBACK(cuMemAllocHost_v2, cuMemAllocHost);
    LOAD_CU(cuMemFreeHost);
    LOAD_CU(cuMemHostAlloc);
    LOAD_CU(cuMemcpy);
    LOAD_CU(cuMemcpyAsync);
    LOAD_CU_FALLBACK(cuMemcpyHtoD_v2, cuMemcpyHtoD);
    LOAD_CU_FALLBACK(cuMemcpyDtoH_v2, cuMemcpyDtoH);
    LOAD_CU_FALLBACK(cuMemcpyDtoD_v2, cuMemcpyDtoD);
    LOAD_CU_FALLBACK(cuMemcpyHtoDAsync_v2, cuMemcpyHtoDAsync);
    LOAD_CU_FALLBACK(cuMemcpyDtoHAsync_v2, cuMemcpyDtoHAsync);
    LOAD_CU_FALLBACK(cuMemcpyDtoDAsync_v2, cuMemcpyDtoDAsync);
    LOAD_CU_FALLBACK(cuMemsetD8_v2, cuMemsetD8);
    LOAD_CU_FALLBACK(cuMemsetD32_v2, cuMemsetD32);
    LOAD_CU_FALLBACK(cuMemGetInfo_v2, cuMemGetInfo);

    LOAD_CU(cuModuleLoad);
    LOAD_CU(cuModuleLoadData);
    LOAD_CU(cuModuleLoadDataEx);
    LOAD_CU(cuModuleUnload);
    LOAD_CU(cuModuleGetFunction);
    LOAD_CU_FALLBACK(cuModuleGetGlobal_v2, cuModuleGetGlobal);
    LOAD_CU(cuLaunchKernel);

    LOAD_CU(cuStreamCreate);
    LOAD_CU(cuStreamCreateWithPriority);
    LOAD_CU_FALLBACK(cuStreamDestroy_v2, cuStreamDestroy);
    LOAD_CU(cuStreamSynchronize);
    LOAD_CU(cuStreamQuery);
    LOAD_CU(cuStreamWaitEvent);

    LOAD_CU(cuEventCreate);
    LOAD_CU_FALLBACK(cuEventDestroy_v2, cuEventDestroy);
    LOAD_CU(cuEventRecord);
    LOAD_CU(cuEventSynchronize);
    LOAD_CU(cuEventQuery);
    LOAD_CU(cuEventElapsedTime);

#undef LOAD_CU_FALLBACK
#undef LOAD_CU

    TT_TRACE("nvcuda: loaded host libcuda.so.1 (%p)\n", g_cu_lib);
}

static inline void cu_ensure_host(void)
{
    pthread_once(&g_cu_init_once, cu_load_host_impl);
}

static inline CUresult cu_no_host_err(void)
{
    return g_cu_lib ? CUDA_ERROR_NOT_SUPPORTED : CUDA_ERROR_NO_DEVICE;
}

} /* anonymous namespace */

/* ==================================================================
 *  Init, Version & Error APIs
 * ================================================================== */

static WINAPI CUresult tt_cuInit(unsigned int Flags)
{
    if (Flags != 0) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuInit) return CUDA_ERROR_NO_DEVICE;
    return host_cuInit(Flags);
}

static WINAPI CUresult tt_cuDriverGetVersion(int *driverVersion)
{
    if (!tt_probe_write_obj(driverVersion)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDriverGetVersion) {
        int zero = 0;
        if (!tt_poke_copy(driverVersion, &zero, sizeof(zero))) return CUDA_ERROR_INVALID_VALUE;
        return CUDA_ERROR_NO_DEVICE;
    }
    int ver = 0;
    CUresult r = host_cuDriverGetVersion(&ver);
    if (r == CUDA_SUCCESS && !tt_poke_copy(driverVersion, &ver, sizeof(ver)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuGetErrorName(CUresult error, const char **pStr)
{
    if (!tt_probe_write_obj(pStr)) return CUDA_ERROR_INVALID_VALUE;
    const char *s = nullptr;
    cu_ensure_host();
    if (host_cuGetErrorName) {
        CUresult r = host_cuGetErrorName(error, &s);
        if (r == CUDA_SUCCESS && s)
            return tt_poke_copy(pStr, &s, sizeof(s)) ? CUDA_SUCCESS : CUDA_ERROR_INVALID_VALUE;
    }
    const CuErrorInfo *info = lookup_cu_error(error);
    if (!info) {
        (void)tt_poke_copy(pStr, &s, sizeof(s));
        return CUDA_ERROR_INVALID_VALUE;
    }
    s = info->name;
    return tt_poke_copy(pStr, &s, sizeof(s)) ? CUDA_SUCCESS : CUDA_ERROR_INVALID_VALUE;
}

static WINAPI CUresult tt_cuGetErrorString(CUresult error, const char **pStr)
{
    if (!tt_probe_write_obj(pStr)) return CUDA_ERROR_INVALID_VALUE;
    const char *s = nullptr;
    cu_ensure_host();
    if (host_cuGetErrorString) {
        CUresult r = host_cuGetErrorString(error, &s);
        if (r == CUDA_SUCCESS && s)
            return tt_poke_copy(pStr, &s, sizeof(s)) ? CUDA_SUCCESS : CUDA_ERROR_INVALID_VALUE;
    }
    const CuErrorInfo *info = lookup_cu_error(error);
    if (!info) {
        (void)tt_poke_copy(pStr, &s, sizeof(s));
        return CUDA_ERROR_INVALID_VALUE;
    }
    s = info->desc;
    return tt_poke_copy(pStr, &s, sizeof(s)) ? CUDA_SUCCESS : CUDA_ERROR_INVALID_VALUE;
}

/* ==================================================================
 *  Device Management APIs
 * ================================================================== */

static WINAPI CUresult tt_cuDeviceGetCount(int *count)
{
    if (!tt_probe_write_obj(count)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceGetCount) {
        int zero = 0;
        if (!tt_poke_copy(count, &zero, sizeof(zero))) return CUDA_ERROR_INVALID_VALUE;
        return CUDA_ERROR_NO_DEVICE;
    }
    int c = 0;
    CUresult r = host_cuDeviceGetCount(&c);
    if (r == CUDA_SUCCESS && !tt_poke_copy(count, &c, sizeof(c)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDeviceGet(CUdevice *device, int ordinal)
{
    if (!tt_probe_write_obj(device)) return CUDA_ERROR_INVALID_VALUE;
    if (ordinal < 0) return CUDA_ERROR_INVALID_DEVICE;
    cu_ensure_host();
    if (!host_cuDeviceGet) return cu_no_host_err();
    CUdevice dev = 0;
    CUresult r = host_cuDeviceGet(&dev, ordinal);
    if (r == CUDA_SUCCESS && !tt_poke_copy(device, &dev, sizeof(dev)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDeviceGetName(char *name, int len, CUdevice dev)
{
    if (!name || len <= 0 || !tt_mem_writable(name, (size_t)len)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceGetName) return cu_no_host_err();
    return host_cuDeviceGetName(name, len, dev);
}

static WINAPI CUresult tt_cuDeviceGetUuid(CUuuid *uuid, CUdevice dev)
{
    if (!tt_probe_write_obj(uuid)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceGetUuid) return cu_no_host_err();
    CUuuid u = {};
    CUresult r = host_cuDeviceGetUuid(&u, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(uuid, &u, sizeof(u)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDeviceGetUuid_v2(CUuuid *uuid, CUdevice dev)
{
    if (!tt_probe_write_obj(uuid)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceGetUuid_v2) return cu_no_host_err();
    CUuuid u = {};
    CUresult r = host_cuDeviceGetUuid_v2(&u, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(uuid, &u, sizeof(u)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDeviceTotalMem_v2(size_t *bytes, CUdevice dev)
{
    if (!tt_probe_write_obj(bytes)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceTotalMem_v2) return cu_no_host_err();
    size_t sz = 0;
    CUresult r = host_cuDeviceTotalMem_v2(&sz, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(bytes, &sz, sizeof(sz)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDeviceTotalMem(uint32_t *bytes, CUdevice dev)
{
    if (!tt_probe_write_obj(bytes)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceTotalMem_v2) return cu_no_host_err();
    size_t sz = 0;
    CUresult r = host_cuDeviceTotalMem_v2(&sz, dev);
    if (r == CUDA_SUCCESS) {
        uint32_t clamped = sz > UINT32_MAX ? UINT32_MAX : (uint32_t)sz;
        if (!tt_poke_copy(bytes, &clamped, sizeof(clamped)))
            return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuDeviceGetAttribute(int *pi, int attrib, CUdevice dev)
{
    if (!tt_probe_write_obj(pi)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDeviceGetAttribute) return cu_no_host_err();
    int v = 0;
    CUresult r = host_cuDeviceGetAttribute(&v, attrib, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pi, &v, sizeof(v)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDevicePrimaryCtxRetain(CUcontext *pctx, CUdevice dev)
{
    if (!tt_probe_write_obj(pctx)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDevicePrimaryCtxRetain) return cu_no_host_err();
    CUcontext ctx = nullptr;
    CUresult r = host_cuDevicePrimaryCtxRetain(&ctx, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pctx, &ctx, sizeof(ctx))) {
        if (host_cuDevicePrimaryCtxRelease_v2) host_cuDevicePrimaryCtxRelease_v2(dev);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuDevicePrimaryCtxRelease_v2(CUdevice dev)
{
    cu_ensure_host();
    if (!host_cuDevicePrimaryCtxRelease_v2) return cu_no_host_err();
    return host_cuDevicePrimaryCtxRelease_v2(dev);
}

static WINAPI CUresult tt_cuDevicePrimaryCtxGetState(CUdevice dev, unsigned int *flags, int *active)
{
    if (!tt_probe_write_obj(flags) || !tt_probe_write_obj(active)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuDevicePrimaryCtxGetState) return cu_no_host_err();
    unsigned int fl = 0;
    int act = 0;
    CUresult r = host_cuDevicePrimaryCtxGetState(dev, &fl, &act);
    if (r == CUDA_SUCCESS &&
        (!tt_poke_copy(flags, &fl, sizeof(fl)) || !tt_poke_copy(active, &act, sizeof(act))))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuDevicePrimaryCtxReset_v2(CUdevice dev)
{
    cu_ensure_host();
    if (!host_cuDevicePrimaryCtxReset_v2) return cu_no_host_err();
    return host_cuDevicePrimaryCtxReset_v2(dev);
}

static WINAPI CUresult tt_cuDevicePrimaryCtxSetFlags_v2(CUdevice dev, unsigned int flags)
{
    cu_ensure_host();
    if (!host_cuDevicePrimaryCtxSetFlags_v2) return cu_no_host_err();
    return host_cuDevicePrimaryCtxSetFlags_v2(dev, flags);
}

/* ==================================================================
 *  Context Management APIs
 * ================================================================== */

static WINAPI CUresult tt_cuCtxCreate_v2(CUcontext *pctx, unsigned int flags, CUdevice dev)
{
    if (!tt_probe_write_obj(pctx)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuCtxCreate_v2) return cu_no_host_err();
    CUcontext ctx = nullptr;
    CUresult r = host_cuCtxCreate_v2(&ctx, flags, dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pctx, &ctx, sizeof(ctx))) {
        if (host_cuCtxDestroy_v2) host_cuCtxDestroy_v2(ctx);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuCtxDestroy_v2(CUcontext ctx)
{
    if (!ctx) return CUDA_ERROR_INVALID_CONTEXT;
    cu_ensure_host();
    if (!host_cuCtxDestroy_v2) return cu_no_host_err();
    return host_cuCtxDestroy_v2(ctx);
}

static WINAPI CUresult tt_cuCtxPushCurrent_v2(CUcontext ctx)
{
    if (!ctx) return CUDA_ERROR_INVALID_CONTEXT;
    cu_ensure_host();
    if (!host_cuCtxPushCurrent_v2) return cu_no_host_err();
    return host_cuCtxPushCurrent_v2(ctx);
}

static WINAPI CUresult tt_cuCtxPopCurrent_v2(CUcontext *pctx)
{
    if (pctx && !tt_probe_write_obj(pctx)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuCtxPopCurrent_v2) return cu_no_host_err();
    CUcontext ctx = nullptr;
    CUresult r = host_cuCtxPopCurrent_v2(pctx ? &ctx : nullptr);
    if (r == CUDA_SUCCESS && pctx && !tt_poke_copy(pctx, &ctx, sizeof(ctx))) {
        if (ctx && host_cuCtxPushCurrent_v2) host_cuCtxPushCurrent_v2(ctx);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuCtxGetCurrent(CUcontext *pctx)
{
    if (!tt_probe_write_obj(pctx)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuCtxGetCurrent) return cu_no_host_err();
    CUcontext ctx = nullptr;
    CUresult r = host_cuCtxGetCurrent(&ctx);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pctx, &ctx, sizeof(ctx)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuCtxSetCurrent(CUcontext ctx)
{
    cu_ensure_host();
    if (!host_cuCtxSetCurrent) return cu_no_host_err();
    return host_cuCtxSetCurrent(ctx);
}

static WINAPI CUresult tt_cuCtxGetDevice(CUdevice *device)
{
    if (!tt_probe_write_obj(device)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuCtxGetDevice) return cu_no_host_err();
    CUdevice dev = 0;
    CUresult r = host_cuCtxGetDevice(&dev);
    if (r == CUDA_SUCCESS && !tt_poke_copy(device, &dev, sizeof(dev)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuCtxSynchronize(void)
{
    cu_ensure_host();
    if (!host_cuCtxSynchronize) return cu_no_host_err();
    return host_cuCtxSynchronize();
}

/* ==================================================================
 *  Memory Management APIs
 * ================================================================== */

static WINAPI CUresult tt_cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize)
{
    if (!tt_probe_write_obj(dptr) || bytesize == 0) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemAlloc_v2) return cu_no_host_err();
    CUdeviceptr dp = 0;
    CUresult r = host_cuMemAlloc_v2(&dp, bytesize);
    if (r == CUDA_SUCCESS && !tt_poke_copy(dptr, &dp, sizeof(dp))) {
        if (host_cuMemFree_v2) host_cuMemFree_v2(dp);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuMemAlloc(CUdeviceptr_v1 *dptr, uint32_t bytesize)
{
    if (!tt_probe_write_obj(dptr) || bytesize == 0) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemAlloc_v2) return cu_no_host_err();
    CUdeviceptr dp = 0;
    CUresult r = host_cuMemAlloc_v2(&dp, bytesize);
    if (r == CUDA_SUCCESS) {
        if (dp > UINT32_MAX) {
            if (host_cuMemFree_v2) host_cuMemFree_v2(dp);
            return CUDA_ERROR_OUT_OF_MEMORY;
        }
        CUdeviceptr_v1 dp32 = (CUdeviceptr_v1)dp;
        if (!tt_poke_copy(dptr, &dp32, sizeof(dp32))) {
            if (host_cuMemFree_v2) host_cuMemFree_v2(dp);
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    return r;
}

static WINAPI CUresult tt_cuMemFree_v2(CUdeviceptr dptr)
{
    cu_ensure_host();
    if (!host_cuMemFree_v2) return cu_no_host_err();
    return host_cuMemFree_v2(dptr);
}

static WINAPI CUresult tt_cuMemFree(CUdeviceptr_v1 dptr)
{
    return tt_cuMemFree_v2((CUdeviceptr)dptr);
}

static WINAPI CUresult tt_cuMemAllocHost_v2(void **pp, size_t bytesize)
{
    if (!tt_probe_out_ptr(pp) || bytesize == 0) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemAllocHost_v2) return cu_no_host_err();
    void *p = nullptr;
    CUresult r = host_cuMemAllocHost_v2(&p, bytesize);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pp, &p, sizeof(p))) {
        if (host_cuMemFreeHost) host_cuMemFreeHost(p);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuMemAllocHost(void **pp, uint32_t bytesize)
{
    return tt_cuMemAllocHost_v2(pp, bytesize);
}

static WINAPI CUresult tt_cuMemFreeHost(void *p)
{
    cu_ensure_host();
    if (!host_cuMemFreeHost) return cu_no_host_err();
    return host_cuMemFreeHost(p);
}

static WINAPI CUresult tt_cuMemHostAlloc(void **pp, size_t bytesize, unsigned int Flags)
{
    if (!tt_probe_out_ptr(pp) || bytesize == 0) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemHostAlloc) return cu_no_host_err();
    void *p = nullptr;
    CUresult r = host_cuMemHostAlloc(&p, bytesize, Flags);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pp, &p, sizeof(p))) {
        if (host_cuMemFreeHost) host_cuMemFreeHost(p);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuMemcpy(CUdeviceptr dst, CUdeviceptr src, size_t ByteCount)
{
    cu_ensure_host();
    if (!host_cuMemcpy) return cu_no_host_err();
    return host_cuMemcpy(dst, src, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyAsync(CUdeviceptr dst, CUdeviceptr src, size_t ByteCount, CUstream hStream)
{
    cu_ensure_host();
    if (!host_cuMemcpyAsync) return cu_no_host_err();
    return host_cuMemcpyAsync(dst, src, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyHtoD_v2(CUdeviceptr dstDevice, const void *srcHost, size_t ByteCount)
{
    if (ByteCount > 0 && (!srcHost || !tt_mem_readable(srcHost, ByteCount)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemcpyHtoD_v2) return cu_no_host_err();
    return host_cuMemcpyHtoD_v2(dstDevice, srcHost, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyHtoD(CUdeviceptr_v1 dstDevice, const void *srcHost, uint32_t ByteCount)
{
    return tt_cuMemcpyHtoD_v2((CUdeviceptr)dstDevice, srcHost, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyDtoH_v2(void *dstHost, CUdeviceptr srcDevice, size_t ByteCount)
{
    if (ByteCount > 0 && (!dstHost || !tt_mem_writable(dstHost, ByteCount)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemcpyDtoH_v2) return cu_no_host_err();
    return host_cuMemcpyDtoH_v2(dstHost, srcDevice, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyDtoH(void *dstHost, CUdeviceptr_v1 srcDevice, uint32_t ByteCount)
{
    return tt_cuMemcpyDtoH_v2(dstHost, (CUdeviceptr)srcDevice, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyDtoD_v2(CUdeviceptr dstDevice, CUdeviceptr srcDevice, size_t ByteCount)
{
    cu_ensure_host();
    if (!host_cuMemcpyDtoD_v2) return cu_no_host_err();
    return host_cuMemcpyDtoD_v2(dstDevice, srcDevice, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyDtoD(CUdeviceptr_v1 dstDevice, CUdeviceptr_v1 srcDevice, uint32_t ByteCount)
{
    return tt_cuMemcpyDtoD_v2((CUdeviceptr)dstDevice, (CUdeviceptr)srcDevice, ByteCount);
}

static WINAPI CUresult tt_cuMemcpyHtoDAsync_v2(CUdeviceptr dstDevice, const void *srcHost, size_t ByteCount, CUstream hStream)
{
    if (ByteCount > 0 && (!srcHost || !tt_mem_readable(srcHost, ByteCount)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemcpyHtoDAsync_v2) return cu_no_host_err();
    return host_cuMemcpyHtoDAsync_v2(dstDevice, srcHost, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyHtoDAsync(CUdeviceptr_v1 dstDevice, const void *srcHost, uint32_t ByteCount, CUstream hStream)
{
    return tt_cuMemcpyHtoDAsync_v2((CUdeviceptr)dstDevice, srcHost, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyDtoHAsync_v2(void *dstHost, CUdeviceptr srcDevice, size_t ByteCount, CUstream hStream)
{
    if (ByteCount > 0 && (!dstHost || !tt_mem_writable(dstHost, ByteCount)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemcpyDtoHAsync_v2) return cu_no_host_err();
    return host_cuMemcpyDtoHAsync_v2(dstHost, srcDevice, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyDtoHAsync(void *dstHost, CUdeviceptr_v1 srcDevice, uint32_t ByteCount, CUstream hStream)
{
    return tt_cuMemcpyDtoHAsync_v2(dstHost, (CUdeviceptr)srcDevice, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyDtoDAsync_v2(CUdeviceptr dstDevice, CUdeviceptr srcDevice, size_t ByteCount, CUstream hStream)
{
    cu_ensure_host();
    if (!host_cuMemcpyDtoDAsync_v2) return cu_no_host_err();
    return host_cuMemcpyDtoDAsync_v2(dstDevice, srcDevice, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemcpyDtoDAsync(CUdeviceptr_v1 dstDevice, CUdeviceptr_v1 srcDevice, uint32_t ByteCount, CUstream hStream)
{
    return tt_cuMemcpyDtoDAsync_v2((CUdeviceptr)dstDevice, (CUdeviceptr)srcDevice, ByteCount, hStream);
}

static WINAPI CUresult tt_cuMemsetD8_v2(CUdeviceptr dstDevice, unsigned char uc, size_t N)
{
    cu_ensure_host();
    if (!host_cuMemsetD8_v2) return cu_no_host_err();
    return host_cuMemsetD8_v2(dstDevice, uc, N);
}

static WINAPI CUresult tt_cuMemsetD8(CUdeviceptr_v1 dstDevice, unsigned char uc, uint32_t N)
{
    return tt_cuMemsetD8_v2((CUdeviceptr)dstDevice, uc, N);
}

static WINAPI CUresult tt_cuMemsetD32_v2(CUdeviceptr dstDevice, unsigned int ui, size_t N)
{
    cu_ensure_host();
    if (!host_cuMemsetD32_v2) return cu_no_host_err();
    return host_cuMemsetD32_v2(dstDevice, ui, N);
}

static WINAPI CUresult tt_cuMemsetD32(CUdeviceptr_v1 dstDevice, unsigned int ui, uint32_t N)
{
    return tt_cuMemsetD32_v2((CUdeviceptr)dstDevice, ui, N);
}

static WINAPI CUresult tt_cuMemGetInfo_v2(size_t *free_mem, size_t *total_mem)
{
    if ((free_mem && !tt_probe_write_obj(free_mem)) || (total_mem && !tt_probe_write_obj(total_mem)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemGetInfo_v2) return cu_no_host_err();
    size_t f = 0, t = 0;
    CUresult r = host_cuMemGetInfo_v2(free_mem ? &f : nullptr, total_mem ? &t : nullptr);
    if (r == CUDA_SUCCESS) {
        if ((free_mem && !tt_poke_copy(free_mem, &f, sizeof(f))) ||
            (total_mem && !tt_poke_copy(total_mem, &t, sizeof(t))))
            return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuMemGetInfo(uint32_t *free_mem, uint32_t *total_mem)
{
    if ((free_mem && !tt_probe_write_obj(free_mem)) || (total_mem && !tt_probe_write_obj(total_mem)))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuMemGetInfo_v2) return cu_no_host_err();
    size_t f = 0, t = 0;
    CUresult r = host_cuMemGetInfo_v2(free_mem ? &f : nullptr, total_mem ? &t : nullptr);
    if (r == CUDA_SUCCESS) {
        if (free_mem) {
            uint32_t f32 = f > UINT32_MAX ? UINT32_MAX : (uint32_t)f;
            if (!tt_poke_copy(free_mem, &f32, sizeof(f32))) return CUDA_ERROR_INVALID_VALUE;
        }
        if (total_mem) {
            uint32_t t32 = t > UINT32_MAX ? UINT32_MAX : (uint32_t)t;
            if (!tt_poke_copy(total_mem, &t32, sizeof(t32))) return CUDA_ERROR_INVALID_VALUE;
        }
    }
    return r;
}

/* ==================================================================
 *  Module & Kernel Launch APIs
 * ================================================================== */

static WINAPI CUresult tt_cuModuleLoad(CUmodule *module, const char *fname)
{
    if (!tt_probe_write_obj(module)) return CUDA_ERROR_INVALID_VALUE;
    std::string win_path;
    if (!tt_read_guest_astr(fname, win_path, (size_t)INT_MAX) || win_path.empty())
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuModuleLoad) return cu_no_host_err();

    tt::AU utf8_path(win_path.c_str(), tt_file_cp());
    if (!utf8_path.c_str()) return CUDA_ERROR_OUT_OF_MEMORY;
    char *unix_path = tt_win_to_unix(utf8_path.c_str());
    const char *path = unix_path ? unix_path : utf8_path.c_str();
    CUmodule mod = nullptr;
    CUresult r = host_cuModuleLoad(&mod, path);
    free(unix_path);
    if (r == CUDA_SUCCESS && !tt_poke_copy(module, &mod, sizeof(mod))) {
        if (host_cuModuleUnload) host_cuModuleUnload(mod);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuModuleLoadData(CUmodule *module, const void *image)
{
    if (!tt_probe_write_obj(module) || !image || !tt_mem_readable(image, 4))
        return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuModuleLoadData) return cu_no_host_err();
    CUmodule mod = nullptr;
    CUresult r = host_cuModuleLoadData(&mod, image);
    if (r == CUDA_SUCCESS && !tt_poke_copy(module, &mod, sizeof(mod))) {
        if (host_cuModuleUnload) host_cuModuleUnload(mod);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuModuleLoadDataEx(CUmodule *module, const void *image,
                                             unsigned int numOptions, int *options, void **optionValues)
{
    if (!tt_probe_write_obj(module) || !image || !tt_mem_readable(image, 4))
        return CUDA_ERROR_INVALID_VALUE;
    int opts_s[16];
    void *vals_s[16];
    std::unique_ptr<int, decltype(&free)> opts_h(nullptr, free);
    std::unique_ptr<void *, decltype(&free)> vals_h(nullptr, free);
    int *opts = nullptr;
    void **vals = nullptr;
    if (numOptions > 0) {
        size_t obytes = 0, vbytes = 0;
        if (!tt::checked_mul((size_t)numOptions, sizeof(int), &obytes) ||
            !tt::checked_mul((size_t)numOptions, sizeof(void *), &vbytes) ||
            !tt_probe_read_array(options, numOptions, sizeof(int)) ||
            !tt_probe_read_array(optionValues, numOptions, sizeof(void *)))
            return CUDA_ERROR_INVALID_VALUE;
        if (numOptions <= 16) {
            opts = opts_s;
            vals = vals_s;
        } else {
            opts_h.reset((int *)malloc(obytes));
            vals_h.reset((void **)malloc(vbytes));
            if (!opts_h || !vals_h) return CUDA_ERROR_OUT_OF_MEMORY;
            opts = opts_h.get();
            vals = vals_h.get();
        }
        if (!tt_peek_copy(opts, options, obytes) || !tt_peek_copy(vals, optionValues, vbytes))
            return CUDA_ERROR_INVALID_VALUE;

        /* Validate JIT log buffer pointers and output optionValues slots before host libcuda.so.1 */
        constexpr int CU_JIT_THREADS_PER_BLOCK = 1;
        constexpr int CU_JIT_WALL_TIME = 2;
        constexpr int CU_JIT_INFO_LOG_BUFFER = 3;
        constexpr int CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES = 4;
        constexpr int CU_JIT_ERROR_LOG_BUFFER = 5;
        constexpr int CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES = 6;
        constexpr int CU_JIT_GLOBAL_SYMBOL_NAMES = 17;
        constexpr int CU_JIT_GLOBAL_SYMBOL_ADDRESSES = 18;
        constexpr int CU_JIT_GLOBAL_SYMBOL_COUNT = 19;

        void *info_buf = nullptr, *err_buf = nullptr;
        size_t info_sz = 0, err_sz = 0;
        bool has_info_buf = false, has_err_buf = false;
        const char **sym_names = nullptr;
        void **sym_addrs = nullptr;
        size_t sym_cnt = 0;

        auto jit_u32 = [](void *v) -> size_t {
            uint32_t u = 0;
            memcpy(&u, &v, sizeof(u));
            return (size_t)u;
        };
        for (unsigned int i = 0; i < numOptions; i++) {
            int o = opts[i];
            if (o == CU_JIT_THREADS_PER_BLOCK || o == CU_JIT_WALL_TIME ||
                o == CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES || o == CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES) {
                if (!tt_mem_writable(optionValues + i, sizeof(void *)))
                    return CUDA_ERROR_INVALID_VALUE;
            }
            if (o == CU_JIT_INFO_LOG_BUFFER) { has_info_buf = true; info_buf = vals[i]; }
            else if (o == CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES) info_sz = jit_u32(vals[i]);
            else if (o == CU_JIT_ERROR_LOG_BUFFER) { has_err_buf = true; err_buf = vals[i]; }
            else if (o == CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES) err_sz = jit_u32(vals[i]);
            else if (o == CU_JIT_GLOBAL_SYMBOL_NAMES) sym_names = (const char **)vals[i];
            else if (o == CU_JIT_GLOBAL_SYMBOL_ADDRESSES) sym_addrs = (void **)vals[i];
            else if (o == CU_JIT_GLOBAL_SYMBOL_COUNT) sym_cnt = jit_u32(vals[i]);
        }
        if (has_info_buf) {
            if (!info_buf && info_sz > 0) return CUDA_ERROR_INVALID_VALUE;
            if (info_buf && !tt_mem_writable(info_buf, info_sz > 0 ? info_sz : 1))
                return CUDA_ERROR_INVALID_VALUE;
        }
        if (has_err_buf) {
            if (!err_buf && err_sz > 0) return CUDA_ERROR_INVALID_VALUE;
            if (err_buf && !tt_mem_writable(err_buf, err_sz > 0 ? err_sz : 1))
                return CUDA_ERROR_INVALID_VALUE;
        }
        if (sym_cnt > 0) {
            if (sym_names) {
                if (!tt_probe_read_array(sym_names, sym_cnt, sizeof(const char *)))
                    return CUDA_ERROR_INVALID_VALUE;
                for (size_t j = 0; j < sym_cnt; j++) {
                    const char *s = nullptr;
                    if (!tt_peek_copy(&s, sym_names + j, sizeof(s)))
                        return CUDA_ERROR_INVALID_VALUE;
                    size_t slen = 0;
                    if (!s || !tt_safe_cstrnlen(s, (size_t)INT_MAX, &slen) || slen == 0)
                        return CUDA_ERROR_INVALID_VALUE;
                }
            }
            if (sym_addrs && !tt_probe_read_array(sym_addrs, sym_cnt, sizeof(void *)))
                return CUDA_ERROR_INVALID_VALUE;
        }
    }
    cu_ensure_host();
    if (!host_cuModuleLoadDataEx) return cu_no_host_err();
    CUmodule mod = nullptr;
    CUresult r = host_cuModuleLoadDataEx(&mod, image, numOptions,
                                         numOptions ? opts : nullptr,
                                         numOptions ? vals : nullptr);
    for (unsigned int i = 0; i < numOptions; i++) {
        int o = opts[i];
        if (o == 1 || o == 2 || o == 4 || o == 6)
            (void)tt_poke_copy(optionValues + i, &vals[i], sizeof(void *));
    }
    if (r == CUDA_SUCCESS && !tt_poke_copy(module, &mod, sizeof(mod))) {
        if (host_cuModuleUnload) host_cuModuleUnload(mod);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuModuleUnload(CUmodule hmod)
{
    if (!hmod) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuModuleUnload) return cu_no_host_err();
    return host_cuModuleUnload(hmod);
}

static WINAPI CUresult tt_cuModuleGetFunction(CUfunction *hfunc, CUmodule hmod, const char *name)
{
    if (!tt_probe_write_obj(hfunc)) return CUDA_ERROR_INVALID_VALUE;
    std::string fn_name;
    if (!tt_read_guest_astr(name, fn_name, (size_t)INT_MAX) || fn_name.empty())
        return CUDA_ERROR_INVALID_VALUE;
    if (!hmod) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuModuleGetFunction) return cu_no_host_err();
    CUfunction fn = nullptr;
    CUresult r = host_cuModuleGetFunction(&fn, hmod, fn_name.c_str());
    if (r == CUDA_SUCCESS && !tt_poke_copy(hfunc, &fn, sizeof(fn)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

static WINAPI CUresult tt_cuModuleGetGlobal_v2(CUdeviceptr *dptr, size_t *bytes, CUmodule hmod, const char *name)
{
    if ((dptr && !tt_probe_write_obj(dptr)) || (bytes && !tt_probe_write_obj(bytes)))
        return CUDA_ERROR_INVALID_VALUE;
    std::string sym_name;
    if (!tt_read_guest_astr(name, sym_name, (size_t)INT_MAX) || sym_name.empty())
        return CUDA_ERROR_INVALID_VALUE;
    if (!hmod) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuModuleGetGlobal_v2) return cu_no_host_err();
    CUdeviceptr dp = 0;
    size_t sz = 0;
    CUresult r = host_cuModuleGetGlobal_v2(dptr ? &dp : nullptr, bytes ? &sz : nullptr, hmod, sym_name.c_str());
    if (r == CUDA_SUCCESS) {
        if ((dptr && !tt_poke_copy(dptr, &dp, sizeof(dp))) ||
            (bytes && !tt_poke_copy(bytes, &sz, sizeof(sz))))
            return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuModuleGetGlobal(CUdeviceptr_v1 *dptr, uint32_t *bytes, CUmodule hmod, const char *name)
{
    if ((dptr && !tt_probe_write_obj(dptr)) || (bytes && !tt_probe_write_obj(bytes)))
        return CUDA_ERROR_INVALID_VALUE;
    std::string sym_name;
    if (!tt_read_guest_astr(name, sym_name, (size_t)INT_MAX) || sym_name.empty())
        return CUDA_ERROR_INVALID_VALUE;
    if (!hmod) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuModuleGetGlobal_v2) return cu_no_host_err();
    CUdeviceptr dp = 0;
    size_t sz = 0;
    CUresult r = host_cuModuleGetGlobal_v2(dptr ? &dp : nullptr, bytes ? &sz : nullptr, hmod, sym_name.c_str());
    if (r == CUDA_SUCCESS) {
        if (dptr) {
            if (dp > UINT32_MAX) return CUDA_ERROR_OUT_OF_MEMORY;
            CUdeviceptr_v1 dp32 = (CUdeviceptr_v1)dp;
            if (!tt_poke_copy(dptr, &dp32, sizeof(dp32))) return CUDA_ERROR_INVALID_VALUE;
        }
        if (bytes) {
            uint32_t sz32 = sz > UINT32_MAX ? UINT32_MAX : (uint32_t)sz;
            if (!tt_poke_copy(bytes, &sz32, sizeof(sz32))) return CUDA_ERROR_INVALID_VALUE;
        }
    }
    return r;
}

static WINAPI CUresult tt_cuLaunchKernel(CUfunction f,
                                         unsigned int gridDimX, unsigned int gridDimY, unsigned int gridDimZ,
                                         unsigned int blockDimX, unsigned int blockDimY, unsigned int blockDimZ,
                                         unsigned int sharedMemBytes, CUstream hStream,
                                         void **kernelParams, void **extra)
{
    if (!f) return CUDA_ERROR_INVALID_HANDLE;
    if (gridDimX == 0 || gridDimY == 0 || gridDimZ == 0 ||
        blockDimX == 0 || blockDimY == 0 || blockDimZ == 0)
        return CUDA_ERROR_INVALID_VALUE;
    if (kernelParams && extra) return CUDA_ERROR_INVALID_VALUE;
    if (kernelParams && !tt_mem_readable(kernelParams, sizeof(void *)))
        return CUDA_ERROR_INVALID_VALUE;
    if (extra) {
        bool found_end = false;
        const void *buf_ptr = nullptr;
        size_t buf_size = 0;
        bool has_buf_size = false;
        for (size_t i = 0; i < 64; ) {
            void *key_p = nullptr;
            if (!tt_probe_peek_copy(&key_p, extra + i, sizeof(key_p))) return CUDA_ERROR_INVALID_VALUE;
            uintptr_t key = (uintptr_t)key_p;
            if (key == 0 /* CU_LAUNCH_PARAM_END */) { found_end = true; break; }
            void *val = nullptr;
            if (i + 1 >= 64 || !tt_probe_peek_copy(&val, extra + i + 1, sizeof(val)))
                return CUDA_ERROR_INVALID_VALUE;
            if (key == 1 /* CU_LAUNCH_PARAM_BUFFER_POINTER */) {
                buf_ptr = val;
            } else if (key == 2 /* CU_LAUNCH_PARAM_BUFFER_SIZE */) {
                if (!val || !tt_probe_peek_copy(&buf_size, val, sizeof(buf_size)))
                    return CUDA_ERROR_INVALID_VALUE;
                has_buf_size = true;
            } else {
                return CUDA_ERROR_INVALID_VALUE;
            }
            i += 2;
        }
        if (!found_end) return CUDA_ERROR_INVALID_VALUE;
        if (has_buf_size && buf_size > 0) {
            if (!buf_ptr || !tt_mem_readable(buf_ptr, buf_size))
                return CUDA_ERROR_INVALID_VALUE;
        }
    }
    cu_ensure_host();
    if (!host_cuLaunchKernel) return cu_no_host_err();
    return host_cuLaunchKernel(f, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ,
                               sharedMemBytes, hStream, kernelParams, extra);
}

/* ==================================================================
 *  Stream & Event APIs
 * ================================================================== */

static WINAPI CUresult tt_cuStreamCreate(CUstream *phStream, unsigned int Flags)
{
    if (!tt_probe_write_obj(phStream)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuStreamCreate) return cu_no_host_err();
    CUstream st = nullptr;
    CUresult r = host_cuStreamCreate(&st, Flags);
    if (r == CUDA_SUCCESS && !tt_poke_copy(phStream, &st, sizeof(st))) {
        if (host_cuStreamDestroy_v2) host_cuStreamDestroy_v2(st);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuStreamCreateWithPriority(CUstream *phStream, unsigned int flags, int priority)
{
    if (!tt_probe_write_obj(phStream)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuStreamCreateWithPriority) return cu_no_host_err();
    CUstream st = nullptr;
    CUresult r = host_cuStreamCreateWithPriority(&st, flags, priority);
    if (r == CUDA_SUCCESS && !tt_poke_copy(phStream, &st, sizeof(st))) {
        if (host_cuStreamDestroy_v2) host_cuStreamDestroy_v2(st);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuStreamDestroy_v2(CUstream hStream)
{
    if (!hStream) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuStreamDestroy_v2) return cu_no_host_err();
    return host_cuStreamDestroy_v2(hStream);
}

static WINAPI CUresult tt_cuStreamSynchronize(CUstream hStream)
{
    cu_ensure_host();
    if (!host_cuStreamSynchronize) return cu_no_host_err();
    return host_cuStreamSynchronize(hStream);
}

static WINAPI CUresult tt_cuStreamQuery(CUstream hStream)
{
    cu_ensure_host();
    if (!host_cuStreamQuery) return cu_no_host_err();
    return host_cuStreamQuery(hStream);
}

static WINAPI CUresult tt_cuStreamWaitEvent(CUstream hStream, CUevent hEvent, unsigned int Flags)
{
    if (!hEvent) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuStreamWaitEvent) return cu_no_host_err();
    return host_cuStreamWaitEvent(hStream, hEvent, Flags);
}

static WINAPI CUresult tt_cuEventCreate(CUevent *phEvent, unsigned int Flags)
{
    if (!tt_probe_write_obj(phEvent)) return CUDA_ERROR_INVALID_VALUE;
    cu_ensure_host();
    if (!host_cuEventCreate) return cu_no_host_err();
    CUevent ev = nullptr;
    CUresult r = host_cuEventCreate(&ev, Flags);
    if (r == CUDA_SUCCESS && !tt_poke_copy(phEvent, &ev, sizeof(ev))) {
        if (host_cuEventDestroy_v2) host_cuEventDestroy_v2(ev);
        return CUDA_ERROR_INVALID_VALUE;
    }
    return r;
}

static WINAPI CUresult tt_cuEventDestroy_v2(CUevent hEvent)
{
    if (!hEvent) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuEventDestroy_v2) return cu_no_host_err();
    return host_cuEventDestroy_v2(hEvent);
}

static WINAPI CUresult tt_cuEventRecord(CUevent hEvent, CUstream hStream)
{
    if (!hEvent) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuEventRecord) return cu_no_host_err();
    return host_cuEventRecord(hEvent, hStream);
}

static WINAPI CUresult tt_cuEventSynchronize(CUevent hEvent)
{
    if (!hEvent) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuEventSynchronize) return cu_no_host_err();
    return host_cuEventSynchronize(hEvent);
}

static WINAPI CUresult tt_cuEventQuery(CUevent hEvent)
{
    if (!hEvent) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuEventQuery) return cu_no_host_err();
    return host_cuEventQuery(hEvent);
}

static WINAPI CUresult tt_cuEventElapsedTime(float *pMilliseconds, CUevent hStart, CUevent hEnd)
{
    if (!tt_probe_write_obj(pMilliseconds)) return CUDA_ERROR_INVALID_VALUE;
    if (!hStart || !hEnd) return CUDA_ERROR_INVALID_HANDLE;
    cu_ensure_host();
    if (!host_cuEventElapsedTime) return cu_no_host_err();
    float ms = 0.0f;
    CUresult r = host_cuEventElapsedTime(&ms, hStart, hEnd);
    if (r == CUDA_SUCCESS && !tt_poke_copy(pMilliseconds, &ms, sizeof(ms)))
        return CUDA_ERROR_INVALID_VALUE;
    return r;
}

/* ==================================================================
 *  cuGetProcAddress / cuGetProcAddress_v2 (WINAPI thunk resolution)
 * ================================================================== */

static WINAPI CUresult tt_cuGetProcAddress(const char *symbol, void **pfn, int cudaVersion, cuuint64_t flags);
static WINAPI CUresult tt_cuGetProcAddress_v2(const char *symbol, void **pfn, int cudaVersion,
                                              cuuint64_t flags, int32_t *symbolStatus);

namespace {

struct CuProcEntry {
    const char *name;
    int         min_version;
    void       *win_fn;
    int         v2_min_version; /* if > 0 and cudaVersion >= v2_min_version, prefer win_fn_v2 */
    void       *win_fn_v2;
};

static const CuProcEntry *lookup_cu_proc(const char *sym)
{
    static const CuProcEntry table[] = {
        { "cuInit",                       2000, (void *)tt_cuInit,                       0, nullptr },
        { "cuDriverGetVersion",           2020, (void *)tt_cuDriverGetVersion,           0, nullptr },
        { "cuGetErrorName",               6000, (void *)tt_cuGetErrorName,               0, nullptr },
        { "cuGetErrorString",             6000, (void *)tt_cuGetErrorString,             0, nullptr },

        { "cuDeviceGetCount",             2000, (void *)tt_cuDeviceGetCount,             0, nullptr },
        { "cuDeviceGet",                  2000, (void *)tt_cuDeviceGet,                  0, nullptr },
        { "cuDeviceGetName",              2000, (void *)tt_cuDeviceGetName,              0, nullptr },
        { "cuDeviceGetUuid",              9020, (void *)tt_cuDeviceGetUuid,          11040, (void *)tt_cuDeviceGetUuid_v2 },
        { "cuDeviceGetUuid_v2",          11040, (void *)tt_cuDeviceGetUuid_v2,           0, nullptr },
        { "cuDeviceTotalMem",             2000, (void *)tt_cuDeviceTotalMem,          3020, (void *)tt_cuDeviceTotalMem_v2 },
        { "cuDeviceTotalMem_v2",          3020, (void *)tt_cuDeviceTotalMem_v2,          0, nullptr },
        { "cuDeviceGetAttribute",         2000, (void *)tt_cuDeviceGetAttribute,         0, nullptr },
        { "cuDevicePrimaryCtxRetain",     7000, (void *)tt_cuDevicePrimaryCtxRetain,     0, nullptr },
        { "cuDevicePrimaryCtxRelease",    7000, (void *)tt_cuDevicePrimaryCtxRelease_v2, 0, nullptr },
        { "cuDevicePrimaryCtxRelease_v2",11000, (void *)tt_cuDevicePrimaryCtxRelease_v2, 0, nullptr },
        { "cuDevicePrimaryCtxGetState",   7000, (void *)tt_cuDevicePrimaryCtxGetState,   0, nullptr },
        { "cuDevicePrimaryCtxReset",      7000, (void *)tt_cuDevicePrimaryCtxReset_v2,   0, nullptr },
        { "cuDevicePrimaryCtxReset_v2",  11000, (void *)tt_cuDevicePrimaryCtxReset_v2,   0, nullptr },
        { "cuDevicePrimaryCtxSetFlags",   7000, (void *)tt_cuDevicePrimaryCtxSetFlags_v2, 0, nullptr },
        { "cuDevicePrimaryCtxSetFlags_v2",11000,(void *)tt_cuDevicePrimaryCtxSetFlags_v2, 0, nullptr },

        { "cuCtxCreate",                  2000, (void *)tt_cuCtxCreate_v2,               0, nullptr },
        { "cuCtxCreate_v2",               3020, (void *)tt_cuCtxCreate_v2,               0, nullptr },
        { "cuCtxDestroy",                 2000, (void *)tt_cuCtxDestroy_v2,              0, nullptr },
        { "cuCtxDestroy_v2",              4000, (void *)tt_cuCtxDestroy_v2,              0, nullptr },
        { "cuCtxPushCurrent",             2000, (void *)tt_cuCtxPushCurrent_v2,          0, nullptr },
        { "cuCtxPushCurrent_v2",          4000, (void *)tt_cuCtxPushCurrent_v2,          0, nullptr },
        { "cuCtxPopCurrent",              2000, (void *)tt_cuCtxPopCurrent_v2,           0, nullptr },
        { "cuCtxPopCurrent_v2",           4000, (void *)tt_cuCtxPopCurrent_v2,           0, nullptr },
        { "cuCtxGetCurrent",              4000, (void *)tt_cuCtxGetCurrent,              0, nullptr },
        { "cuCtxSetCurrent",              4000, (void *)tt_cuCtxSetCurrent,              0, nullptr },
        { "cuCtxGetDevice",               2000, (void *)tt_cuCtxGetDevice,               0, nullptr },
        { "cuCtxSynchronize",             2000, (void *)tt_cuCtxSynchronize,             0, nullptr },

        { "cuMemAlloc",                   2000, (void *)tt_cuMemAlloc,                3020, (void *)tt_cuMemAlloc_v2 },
        { "cuMemAlloc_v2",                3020, (void *)tt_cuMemAlloc_v2,                0, nullptr },
        { "cuMemFree",                    2000, (void *)tt_cuMemFree,                 3020, (void *)tt_cuMemFree_v2 },
        { "cuMemFree_v2",                 3020, (void *)tt_cuMemFree_v2,                 0, nullptr },
        { "cuMemAllocHost",               2000, (void *)tt_cuMemAllocHost,            3020, (void *)tt_cuMemAllocHost_v2 },
        { "cuMemAllocHost_v2",            3020, (void *)tt_cuMemAllocHost_v2,            0, nullptr },
        { "cuMemFreeHost",                2000, (void *)tt_cuMemFreeHost,                0, nullptr },
        { "cuMemHostAlloc",               2020, (void *)tt_cuMemHostAlloc,               0, nullptr },
        { "cuMemcpy",                     4000, (void *)tt_cuMemcpy,                     0, nullptr },
        { "cuMemcpyAsync",                4000, (void *)tt_cuMemcpyAsync,                0, nullptr },
        { "cuMemcpyHtoD",                 2000, (void *)tt_cuMemcpyHtoD,              3020, (void *)tt_cuMemcpyHtoD_v2 },
        { "cuMemcpyHtoD_v2",              3020, (void *)tt_cuMemcpyHtoD_v2,              0, nullptr },
        { "cuMemcpyDtoH",                 2000, (void *)tt_cuMemcpyDtoH,              3020, (void *)tt_cuMemcpyDtoH_v2 },
        { "cuMemcpyDtoH_v2",              3020, (void *)tt_cuMemcpyDtoH_v2,              0, nullptr },
        { "cuMemcpyDtoD",                 2000, (void *)tt_cuMemcpyDtoD,              3020, (void *)tt_cuMemcpyDtoD_v2 },
        { "cuMemcpyDtoD_v2",              3020, (void *)tt_cuMemcpyDtoD_v2,              0, nullptr },
        { "cuMemcpyHtoDAsync",            2000, (void *)tt_cuMemcpyHtoDAsync,         3020, (void *)tt_cuMemcpyHtoDAsync_v2 },
        { "cuMemcpyHtoDAsync_v2",         3020, (void *)tt_cuMemcpyHtoDAsync_v2,         0, nullptr },
        { "cuMemcpyDtoHAsync",            2000, (void *)tt_cuMemcpyDtoHAsync,         3020, (void *)tt_cuMemcpyDtoHAsync_v2 },
        { "cuMemcpyDtoHAsync_v2",         3020, (void *)tt_cuMemcpyDtoHAsync_v2,         0, nullptr },
        { "cuMemcpyDtoDAsync",            2000, (void *)tt_cuMemcpyDtoDAsync,         3020, (void *)tt_cuMemcpyDtoDAsync_v2 },
        { "cuMemcpyDtoDAsync_v2",         3020, (void *)tt_cuMemcpyDtoDAsync_v2,         0, nullptr },
        { "cuMemsetD8",                   2000, (void *)tt_cuMemsetD8,                3020, (void *)tt_cuMemsetD8_v2 },
        { "cuMemsetD8_v2",                3020, (void *)tt_cuMemsetD8_v2,                0, nullptr },
        { "cuMemsetD32",                  2000, (void *)tt_cuMemsetD32,               3020, (void *)tt_cuMemsetD32_v2 },
        { "cuMemsetD32_v2",               3020, (void *)tt_cuMemsetD32_v2,               0, nullptr },
        { "cuMemGetInfo",                 2000, (void *)tt_cuMemGetInfo,              3020, (void *)tt_cuMemGetInfo_v2 },
        { "cuMemGetInfo_v2",              3020, (void *)tt_cuMemGetInfo_v2,              0, nullptr },

        { "cuModuleLoad",                 2000, (void *)tt_cuModuleLoad,                 0, nullptr },
        { "cuModuleLoadData",             2000, (void *)tt_cuModuleLoadData,             0, nullptr },
        { "cuModuleLoadDataEx",           2010, (void *)tt_cuModuleLoadDataEx,           0, nullptr },
        { "cuModuleUnload",               2000, (void *)tt_cuModuleUnload,               0, nullptr },
        { "cuModuleGetFunction",          2000, (void *)tt_cuModuleGetFunction,          0, nullptr },
        { "cuModuleGetGlobal",            2000, (void *)tt_cuModuleGetGlobal,         3020, (void *)tt_cuModuleGetGlobal_v2 },
        { "cuModuleGetGlobal_v2",         3020, (void *)tt_cuModuleGetGlobal_v2,         0, nullptr },
        { "cuLaunchKernel",               4000, (void *)tt_cuLaunchKernel,               0, nullptr },

        { "cuStreamCreate",               2000, (void *)tt_cuStreamCreate,               0, nullptr },
        { "cuStreamCreateWithPriority",   5050, (void *)tt_cuStreamCreateWithPriority,   0, nullptr },
        { "cuStreamDestroy",              2000, (void *)tt_cuStreamDestroy_v2,           0, nullptr },
        { "cuStreamDestroy_v2",           4000, (void *)tt_cuStreamDestroy_v2,           0, nullptr },
        { "cuStreamSynchronize",          2000, (void *)tt_cuStreamSynchronize,          0, nullptr },
        { "cuStreamQuery",                2000, (void *)tt_cuStreamQuery,                0, nullptr },
        { "cuStreamWaitEvent",            3020, (void *)tt_cuStreamWaitEvent,            0, nullptr },

        { "cuEventCreate",                2000, (void *)tt_cuEventCreate,                0, nullptr },
        { "cuEventDestroy",               2000, (void *)tt_cuEventDestroy_v2,            0, nullptr },
        { "cuEventDestroy_v2",            4000, (void *)tt_cuEventDestroy_v2,            0, nullptr },
        { "cuEventRecord",                2000, (void *)tt_cuEventRecord,                0, nullptr },
        { "cuEventSynchronize",           2000, (void *)tt_cuEventSynchronize,           0, nullptr },
        { "cuEventQuery",                 2000, (void *)tt_cuEventQuery,                 0, nullptr },
        { "cuEventElapsedTime",           2000, (void *)tt_cuEventElapsedTime,           0, nullptr },

        { "cuGetProcAddress",            11030, (void *)tt_cuGetProcAddress,         12000, (void *)tt_cuGetProcAddress_v2 },
        { "cuGetProcAddress_v2",         12000, (void *)tt_cuGetProcAddress_v2,          0, nullptr },
    };
    for (const auto &e : table) {
        if (!strcmp(sym, e.name)) return &e;
    }
    return nullptr;
}

} /* anonymous namespace */

static CUresult cu_get_proc_address_impl(const char *symbol, void **pfn, int cudaVersion,
                                         cuuint64_t flags, int32_t *status_out)
{
    if (!tt_probe_out_ptr(pfn)) return CUDA_ERROR_INVALID_VALUE;
    std::string sym;
    if (!tt_read_guest_astr(symbol, sym, (size_t)INT_MAX) || sym.empty())
        return CUDA_ERROR_INVALID_VALUE;
    if (cudaVersion <= 0 || (flags & ~CU_GET_PROC_ADDRESS_VALID_FLAGS) != 0)
        return CUDA_ERROR_INVALID_VALUE;

    const CuProcEntry *e = lookup_cu_proc(sym.c_str());
    if (!e) {
        *status_out = CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND;
        return CUDA_SUCCESS;
    }
    if (cudaVersion < e->min_version) {
        *status_out = CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT;
        return CUDA_SUCCESS;
    }
    void *fn = (e->v2_min_version > 0 && cudaVersion >= e->v2_min_version && e->win_fn_v2)
                   ? e->win_fn_v2
                   : e->win_fn;
    if (!tt_poke_copy(pfn, &fn, sizeof(fn))) return CUDA_ERROR_INVALID_VALUE;
    *status_out = CU_GET_PROC_ADDRESS_SUCCESS;
    return CUDA_SUCCESS;
}

static WINAPI CUresult tt_cuGetProcAddress_v2(const char *symbol, void **pfn, int cudaVersion,
                                              cuuint64_t flags, int32_t *symbolStatus)
{
    if (symbolStatus && !tt_probe_write_obj(symbolStatus)) return CUDA_ERROR_INVALID_VALUE;
    int32_t st = CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND;
    CUresult r = cu_get_proc_address_impl(symbol, pfn, cudaVersion, flags, &st);
    if (r != CUDA_SUCCESS) return r;
    if (symbolStatus && !tt_poke_copy(symbolStatus, &st, sizeof(st)))
        return CUDA_ERROR_INVALID_VALUE;
    return CUDA_SUCCESS;
}

static WINAPI CUresult tt_cuGetProcAddress(const char *symbol, void **pfn, int cudaVersion, cuuint64_t flags)
{
    int32_t st = CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND;
    CUresult r = cu_get_proc_address_impl(symbol, pfn, cudaVersion, flags, &st);
    if (r != CUDA_SUCCESS) return r;
    return st == CU_GET_PROC_ADDRESS_SUCCESS ? CUDA_SUCCESS : CUDA_ERROR_NOT_FOUND;
}

/* ==================================================================
 *  Export table (nvcuda.dll — fallback builtin)
 * ================================================================== */

TT_EXPORTS("nvcuda", nvcuda_exports,
    TT_X(cuInit),
    TT_X(cuDriverGetVersion),
    TT_X(cuGetErrorName),
    TT_X(cuGetErrorString),
    TT_X(cuDeviceGetCount),
    TT_X(cuDeviceGet),
    TT_X(cuDeviceGetName),
    TT_X(cuDeviceGetUuid),
    TT_X(cuDeviceGetUuid_v2),
    TT_X(cuDeviceTotalMem),
    TT_X(cuDeviceTotalMem_v2),
    TT_X(cuDeviceGetAttribute),
    TT_X(cuDevicePrimaryCtxRetain),
    { "cuDevicePrimaryCtxRelease", (void *)tt_cuDevicePrimaryCtxRelease_v2 },
    TT_X(cuDevicePrimaryCtxRelease_v2),
    TT_X(cuDevicePrimaryCtxGetState),
    { "cuDevicePrimaryCtxReset", (void *)tt_cuDevicePrimaryCtxReset_v2 },
    TT_X(cuDevicePrimaryCtxReset_v2),
    { "cuDevicePrimaryCtxSetFlags", (void *)tt_cuDevicePrimaryCtxSetFlags_v2 },
    TT_X(cuDevicePrimaryCtxSetFlags_v2),
    { "cuCtxCreate", (void *)tt_cuCtxCreate_v2 },
    TT_X(cuCtxCreate_v2),
    { "cuCtxDestroy", (void *)tt_cuCtxDestroy_v2 },
    TT_X(cuCtxDestroy_v2),
    { "cuCtxPushCurrent", (void *)tt_cuCtxPushCurrent_v2 },
    TT_X(cuCtxPushCurrent_v2),
    { "cuCtxPopCurrent", (void *)tt_cuCtxPopCurrent_v2 },
    TT_X(cuCtxPopCurrent_v2),
    TT_X(cuCtxGetCurrent),
    TT_X(cuCtxSetCurrent),
    TT_X(cuCtxGetDevice),
    TT_X(cuCtxSynchronize),
    TT_X(cuMemAlloc),
    TT_X(cuMemAlloc_v2),
    TT_X(cuMemFree),
    TT_X(cuMemFree_v2),
    TT_X(cuMemAllocHost),
    TT_X(cuMemAllocHost_v2),
    TT_X(cuMemFreeHost),
    TT_X(cuMemHostAlloc),
    TT_X(cuMemcpy),
    TT_X(cuMemcpyAsync),
    TT_X(cuMemcpyHtoD),
    TT_X(cuMemcpyHtoD_v2),
    TT_X(cuMemcpyDtoH),
    TT_X(cuMemcpyDtoH_v2),
    TT_X(cuMemcpyDtoD),
    TT_X(cuMemcpyDtoD_v2),
    TT_X(cuMemcpyHtoDAsync),
    TT_X(cuMemcpyHtoDAsync_v2),
    TT_X(cuMemcpyDtoHAsync),
    TT_X(cuMemcpyDtoHAsync_v2),
    TT_X(cuMemcpyDtoDAsync),
    TT_X(cuMemcpyDtoDAsync_v2),
    TT_X(cuMemsetD8),
    TT_X(cuMemsetD8_v2),
    TT_X(cuMemsetD32),
    TT_X(cuMemsetD32_v2),
    TT_X(cuMemGetInfo),
    TT_X(cuMemGetInfo_v2),
    TT_X(cuModuleLoad),
    TT_X(cuModuleLoadData),
    TT_X(cuModuleLoadDataEx),
    TT_X(cuModuleUnload),
    TT_X(cuModuleGetFunction),
    TT_X(cuModuleGetGlobal),
    TT_X(cuModuleGetGlobal_v2),
    TT_X(cuLaunchKernel),
    TT_X(cuStreamCreate),
    TT_X(cuStreamCreateWithPriority),
    { "cuStreamDestroy", (void *)tt_cuStreamDestroy_v2 },
    TT_X(cuStreamDestroy_v2),
    TT_X(cuStreamSynchronize),
    TT_X(cuStreamQuery),
    TT_X(cuStreamWaitEvent),
    TT_X(cuEventCreate),
    { "cuEventDestroy", (void *)tt_cuEventDestroy_v2 },
    TT_X(cuEventDestroy_v2),
    TT_X(cuEventRecord),
    TT_X(cuEventSynchronize),
    TT_X(cuEventQuery),
    TT_X(cuEventElapsedTime),
    TT_X(cuGetProcAddress),
    TT_X(cuGetProcAddress_v2))
