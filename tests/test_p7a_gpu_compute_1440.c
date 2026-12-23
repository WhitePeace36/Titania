/*
 * Phase 7 Wave 7.1A GPU Compute Passthrough dual-arch regression test:
 *   - OpenCL.dll: headless clGetPlatformIDs, bad-pointer probing, invalid handle
 *     errors, callback registration validation, clGetExtensionFunctionAddress*
 *     WINAPI thunking.
 *   - nvcuda.dll: cuInit, cuDriverGetVersion, cuDeviceGetCount, cuGetErrorName /
 *     cuGetErrorString, cuGetProcAddress / cuGetProcAddress_v2 WINAPI thunk
 *     resolution + unknown symbol CUDA_ERROR_NOT_FOUND, bad-pointer probing,
 *     honest CUDA_ERROR_NO_DEVICE when headless.
 *   - DirectML.dll: DMLCreateDevice / DMLCreateDevice1 /
 *     DMLCreateDeviceFromD3D12CommandQueue with mock ID3D12Device,
 *     IDMLDebugDevice, IDMLObject private data, CheckFeatureSupport,
 *     CreateOperator / CompileOperator / CreateOperatorInitializer /
 *     CreateBindingTable / CreateCommandRecorder, GetBindingProperties (MSVC sret
 *     ABI), Reset, real CPU compute verification (Identity+ScaleBias, Add, Relu,
 *     Clip, Gemm+C+FusedRelu, Reduce Sum, Cast), bad-pointer probing, and
 *     refcount teardown.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fails++; \
    } \
} while (0)

#define CHECK_NEAR(a, b) CHECK(fabsf((a) - (b)) < 1e-4f)

static void *alloc_bad_ptr(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ==================================================================
 *  1. OpenCL.dll tests
 * ================================================================== */

typedef int32_t  cl_int_;
typedef uint32_t cl_uint_;
typedef uint64_t cl_ulong_;
typedef intptr_t cl_ctx_prop_;

static void test_opencl(void *bad)
{
    HMODULE hcl = LoadLibraryA("opencl.dll");
    CHECK(hcl != NULL);
    if (!hcl) return;

    cl_int_ (WINAPI *pGetPlatformIDs)(cl_uint_, void **, cl_uint_ *) =
        (void *)GetProcAddress(hcl, "clGetPlatformIDs");
    cl_int_ (WINAPI *pGetPlatformInfo)(void *, cl_uint_, size_t, void *, size_t *) =
        (void *)GetProcAddress(hcl, "clGetPlatformInfo");
    cl_int_ (WINAPI *pGetDeviceIDs)(void *, cl_ulong_, cl_uint_, void **, cl_uint_ *) =
        (void *)GetProcAddress(hcl, "clGetDeviceIDs");
    void *(WINAPI *pCreateContext)(const cl_ctx_prop_ *, cl_uint_, void *const *, void *, void *, cl_int_ *) =
        (void *)GetProcAddress(hcl, "clCreateContext");
    void *(WINAPI *pCreateQueue)(void *, void *, cl_ulong_, cl_int_ *) =
        (void *)GetProcAddress(hcl, "clCreateCommandQueue");
    cl_int_ (WINAPI *pBuildProgram)(void *, cl_uint_, void *const *, const char *, void *, void *) =
        (void *)GetProcAddress(hcl, "clBuildProgram");
    cl_int_ (WINAPI *pCompileProgram)(void *, cl_uint_, void *const *, const char *, cl_uint_,
                                      void *const *, const char **, void *, void *) =
        (void *)GetProcAddress(hcl, "clCompileProgram");
    void *(WINAPI *pLinkProgram)(void *, cl_uint_, void *const *, const char *, cl_uint_,
                                 void *const *, void *, void *, cl_int_ *) =
        (void *)GetProcAddress(hcl, "clLinkProgram");
    cl_int_ (WINAPI *pSetEventCb)(void *, cl_int_, void *, void *) =
        (void *)GetProcAddress(hcl, "clSetEventCallback");
    cl_int_ (WINAPI *pSetMemDtor)(void *, void *, void *) =
        (void *)GetProcAddress(hcl, "clSetMemObjectDestructorCallback");
    void *(WINAPI *pGetExtFn)(const char *) =
        (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddress");
    void *(WINAPI *pGetExtFnPlat)(void *, const char *) =
        (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddressForPlatform");

    CHECK(pGetPlatformIDs && pGetPlatformInfo && pGetDeviceIDs && pCreateContext &&
          pCreateQueue && pBuildProgram && pCompileProgram && pLinkProgram &&
          pSetEventCb && pSetMemDtor && pGetExtFn && pGetExtFnPlat);
    if (!pGetPlatformIDs) { FreeLibrary(hcl); return; }

    /* Bad-pointer & invalid-arg probing */
    cl_uint_ np = 0xdeadbeef;
    void *plat_slot = NULL;
    CHECK(pGetPlatformIDs(0, NULL, NULL) == -30 /* CL_INVALID_VALUE */);
    CHECK(pGetPlatformIDs(0, &plat_slot, &np) == -30);
    CHECK(pGetPlatformIDs(1, (void **)bad, &np) == -30);
    CHECK(pGetPlatformIDs(0, NULL, (cl_uint_ *)bad) == -30);

    /* Headless platform query (0 platforms -> CL_PLATFORM_NOT_FOUND_KHR or CL_SUCCESS) */
    np = 0xdeadbeef;
    cl_int_ r = pGetPlatformIDs(0, NULL, &np);
    CHECK(r == 0 || r == -1001 /* CL_PLATFORM_NOT_FOUND_KHR */);
    if (r == -1001) CHECK(np == 0);

    /* Invalid platform/context/queue/program/event/mem errors */
    size_t sz = 0;
    CHECK(pGetPlatformInfo(NULL, 0x0902, 0, NULL, &sz) == -32 /* CL_INVALID_PLATFORM */);
    CHECK(pGetPlatformInfo(bad, 0x0902, 0, NULL, &sz) == -32);
    CHECK(pGetPlatformInfo(NULL, 0x0902, 0, NULL, (size_t *)bad) == -30);
    CHECK(pGetDeviceIDs(bad, 0xFFFFFFFFULL, 0, NULL, &np) == -32);

    cl_int_ err = 0;
    CHECK(pCreateContext(NULL, 0, NULL, NULL, NULL, &err) == NULL && err == -30);
    CHECK(pCreateQueue(NULL, NULL, 0, &err) == NULL && err == -34 /* CL_INVALID_CONTEXT */);
    CHECK(pCreateQueue(bad, bad, 0, &err) == NULL && err == -34);

    /* Callback API validation */
    int cookie = 1;
    CHECK(pBuildProgram(NULL, 0, NULL, NULL, NULL, &cookie) == -30);
    CHECK(pBuildProgram(NULL, 0, NULL, (const char *)bad, NULL, NULL) == -30);
    CHECK(pBuildProgram(NULL, 0, NULL, NULL, NULL, NULL) == -44 /* CL_INVALID_PROGRAM */);
    CHECK(pCompileProgram(NULL, 0, NULL, NULL, 0, NULL, NULL, NULL, &cookie) == -30);
    CHECK(pLinkProgram(NULL, 0, NULL, NULL, 0, NULL, NULL, NULL, &err) == NULL && err == -30);
    CHECK(pSetEventCb(NULL, 0, NULL, NULL) == -30);
    CHECK(pSetEventCb(bad, 0, (void *)test_opencl, NULL) == -58 /* CL_INVALID_EVENT */);
    CHECK(pSetMemDtor(NULL, NULL, NULL) == -30);
    CHECK(pSetMemDtor(bad, (void *)test_opencl, NULL) == -38 /* CL_INVALID_MEM_OBJECT */);

    /* Extension thunk resolution (WINAPI, never raw SysV) */
    CHECK(pGetExtFn(NULL) == NULL);
    CHECK(pGetExtFn((const char *)bad) == NULL);
    CHECK(pGetExtFn("clDefinitelyUnknownExt1440") == NULL);
    CHECK(pGetExtFnPlat(NULL, "clIcdGetPlatformIDsKHR") == NULL);
    CHECK(pGetExtFnPlat(bad, "clIcdGetPlatformIDsKHR") == NULL);

    cl_int_ (WINAPI *pIcdPlats)(cl_uint_, void **, cl_uint_ *) =
        (void *)pGetExtFn("clIcdGetPlatformIDsKHR");
    CHECK(pIcdPlats != NULL);
    if (pIcdPlats) {
        cl_uint_ np2 = 0xdeadbeef;
        cl_int_ r2 = pIcdPlats(0, NULL, &np2);
        CHECK(r2 == 0 || r2 == -1001);
    }

    FreeLibrary(hcl);
}

/* ==================================================================
 *  2. nvcuda.dll tests
 * ================================================================== */

typedef int32_t   CUresult_;
typedef int32_t   CUdevice_;
typedef uintptr_t CUdeviceptr_;

#define CUDA_SUCCESS_              0
#define CUDA_ERROR_INVALID_VALUE_  1
#define CUDA_ERROR_NO_DEVICE_      100
#define CUDA_ERROR_INVALID_DEVICE_ 101
#define CUDA_ERROR_INVALID_HANDLE_ 400
#define CUDA_ERROR_NOT_FOUND_      500

static void test_nvcuda(void *bad)
{
    HMODULE hcu = LoadLibraryA("nvcuda.dll");
    CHECK(hcu != NULL);
    if (!hcu) return;

    CUresult_ (WINAPI *pCuInit)(unsigned int) = (void *)GetProcAddress(hcu, "cuInit");
    CUresult_ (WINAPI *pCuDriverGetVersion)(int *) = (void *)GetProcAddress(hcu, "cuDriverGetVersion");
    CUresult_ (WINAPI *pCuDeviceGetCount)(int *) = (void *)GetProcAddress(hcu, "cuDeviceGetCount");
    CUresult_ (WINAPI *pCuDeviceGet)(CUdevice_ *, int) = (void *)GetProcAddress(hcu, "cuDeviceGet");
    CUresult_ (WINAPI *pCuDeviceGetName)(char *, int, CUdevice_) = (void *)GetProcAddress(hcu, "cuDeviceGetName");
    CUresult_ (WINAPI *pCuDeviceTotalMem_v2)(size_t *, CUdevice_) = (void *)GetProcAddress(hcu, "cuDeviceTotalMem_v2");
    CUresult_ (WINAPI *pCuCtxCreate_v2)(void **, unsigned int, CUdevice_) = (void *)GetProcAddress(hcu, "cuCtxCreate_v2");
    CUresult_ (WINAPI *pCuMemAlloc_v2)(CUdeviceptr_ *, size_t) = (void *)GetProcAddress(hcu, "cuMemAlloc_v2");
    CUresult_ (WINAPI *pCuMemcpyHtoD_v2)(CUdeviceptr_, const void *, size_t) = (void *)GetProcAddress(hcu, "cuMemcpyHtoD_v2");
    CUresult_ (WINAPI *pCuModuleLoad)(void **, const char *) = (void *)GetProcAddress(hcu, "cuModuleLoad");
    CUresult_ (WINAPI *pCuLaunchKernel)(void *, unsigned int, unsigned int, unsigned int,
                                        unsigned int, unsigned int, unsigned int,
                                        unsigned int, void *, void **, void **) =
        (void *)GetProcAddress(hcu, "cuLaunchKernel");
    CUresult_ (WINAPI *pCuStreamCreate)(void **, unsigned int) = (void *)GetProcAddress(hcu, "cuStreamCreate");
    CUresult_ (WINAPI *pCuEventCreate)(void **, unsigned int) = (void *)GetProcAddress(hcu, "cuEventCreate");
    CUresult_ (WINAPI *pCuEventElapsedTime)(float *, void *, void *) = (void *)GetProcAddress(hcu, "cuEventElapsedTime");
    CUresult_ (WINAPI *pCuGetErrorName)(CUresult_, const char **) = (void *)GetProcAddress(hcu, "cuGetErrorName");
    CUresult_ (WINAPI *pCuGetErrorString)(CUresult_, const char **) = (void *)GetProcAddress(hcu, "cuGetErrorString");
    CUresult_ (WINAPI *pCuGetProcAddress)(const char *, void **, int, uint64_t) =
        (void *)GetProcAddress(hcu, "cuGetProcAddress");
    CUresult_ (WINAPI *pCuGetProcAddress_v2)(const char *, void **, int, uint64_t, int32_t *) =
        (void *)GetProcAddress(hcu, "cuGetProcAddress_v2");

    CHECK(pCuInit && pCuDriverGetVersion && pCuDeviceGetCount && pCuDeviceGet &&
          pCuDeviceGetName && pCuDeviceTotalMem_v2 && pCuCtxCreate_v2 && pCuMemAlloc_v2 &&
          pCuMemcpyHtoD_v2 && pCuModuleLoad && pCuLaunchKernel && pCuStreamCreate &&
          pCuEventCreate && pCuEventElapsedTime && pCuGetErrorName && pCuGetErrorString &&
          pCuGetProcAddress && pCuGetProcAddress_v2);
    if (!pCuInit) { FreeLibrary(hcu); return; }

    /* cuInit */
    CHECK(pCuInit(1) == CUDA_ERROR_INVALID_VALUE_);
    CUresult_ init_r = pCuInit(0);
    CHECK(init_r == CUDA_ERROR_NO_DEVICE_ || init_r == CUDA_SUCCESS_);

    /* cuDriverGetVersion */
    CHECK(pCuDriverGetVersion(NULL) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuDriverGetVersion((int *)bad) == CUDA_ERROR_INVALID_VALUE_);
    int drv_ver = -1;
    CUresult_ ver_r = pCuDriverGetVersion(&drv_ver);
    if (init_r == CUDA_ERROR_NO_DEVICE_) {
        CHECK(ver_r == CUDA_ERROR_NO_DEVICE_ && drv_ver == 0);
    } else {
        CHECK(ver_r == CUDA_SUCCESS_ && drv_ver >= 1000);
    }

    /* cuDeviceGetCount */
    CHECK(pCuDeviceGetCount(NULL) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuDeviceGetCount((int *)bad) == CUDA_ERROR_INVALID_VALUE_);
    int dev_cnt = -1;
    CUresult_ cnt_r = pCuDeviceGetCount(&dev_cnt);
    if (init_r == CUDA_ERROR_NO_DEVICE_) {
        CHECK(cnt_r == CUDA_ERROR_NO_DEVICE_ && dev_cnt == 0);
    } else {
        CHECK(cnt_r == CUDA_SUCCESS_ && dev_cnt >= 0);
    }

    /* cuGetErrorName & cuGetErrorString (work even when headless) */
    const char *s = NULL;
    CHECK(pCuGetErrorName(CUDA_SUCCESS_, NULL) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetErrorName(CUDA_SUCCESS_, (const char **)bad) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetErrorName(CUDA_SUCCESS_, &s) == CUDA_SUCCESS_ && s && strcmp(s, "CUDA_SUCCESS") == 0);
    CHECK(pCuGetErrorName(CUDA_ERROR_NO_DEVICE_, &s) == CUDA_SUCCESS_ && s && strcmp(s, "CUDA_ERROR_NO_DEVICE") == 0);
    CHECK(pCuGetErrorName(CUDA_ERROR_NOT_FOUND_, &s) == CUDA_SUCCESS_ && s && strcmp(s, "CUDA_ERROR_NOT_FOUND") == 0);
    CHECK(pCuGetErrorName(0x123456, &s) == CUDA_ERROR_INVALID_VALUE_);

    s = NULL;
    CHECK(pCuGetErrorString(CUDA_SUCCESS_, NULL) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetErrorString(CUDA_SUCCESS_, (const char **)bad) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetErrorString(CUDA_SUCCESS_, &s) == CUDA_SUCCESS_ && s && strlen(s) > 0);
    CHECK(pCuGetErrorString(CUDA_ERROR_NO_DEVICE_, &s) == CUDA_SUCCESS_ && s && strlen(s) > 0);
    CHECK(pCuGetErrorString(0x123456, &s) == CUDA_ERROR_INVALID_VALUE_);

    /* cuGetProcAddress & cuGetProcAddress_v2 */
    void *fn = (void *)(uintptr_t)0xdead;
    int32_t sym_status = -1;
    CHECK(pCuGetProcAddress(NULL, &fn, 12000, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress((const char *)bad, &fn, 12000, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress("cuInit", NULL, 12000, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress("cuInit", (void **)bad, 12000, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress("cuInit", &fn, 0, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress("cuInit", &fn, 12000, 0x100ULL) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuGetProcAddress_v2("cuInit", &fn, 12000, 0, (int32_t *)bad) == CUDA_ERROR_INVALID_VALUE_);

    /* cuGetProcAddress (v1 returns CUDA_ERROR_NOT_FOUND) vs cuGetProcAddress_v2 (CUDA 12 returns CUDA_SUCCESS + symbolStatus) */
    fn = (void *)(uintptr_t)0xdead;
    CHECK(pCuGetProcAddress("cuNoSuchSymbol1440", &fn, 12000, 0) == CUDA_ERROR_NOT_FOUND_ && fn == NULL);

    fn = (void *)(uintptr_t)0xdead;
    sym_status = -1;
    CHECK(pCuGetProcAddress_v2("cuNoSuchSymbol1440", &fn, 12000, 0, &sym_status) == CUDA_SUCCESS_);
    CHECK(fn == NULL && sym_status == 1 /* CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND */);

    fn = (void *)(uintptr_t)0xdead;
    sym_status = -1;
    CHECK(pCuGetProcAddress_v2("cuGetProcAddress_v2", &fn, 10000, 0, &sym_status) == CUDA_SUCCESS_);
    CHECK(fn == NULL && sym_status == 2 /* CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT */);
    CHECK(pCuGetProcAddress("cuGetProcAddress_v2", &fn, 10000, 0) == CUDA_ERROR_NOT_FOUND_ && fn == NULL);

    fn = NULL;
    sym_status = -1;
    CHECK(pCuGetProcAddress_v2("cuInit", &fn, 12000, 0, &sym_status) == CUDA_SUCCESS_);
    CHECK(fn != NULL && sym_status == 0 /* CU_GET_PROC_ADDRESS_SUCCESS */);
    if (fn) {
        /* Invoke resolved WINAPI thunk directly to verify MS ABI / i386 __stdcall */
        CUresult_ (WINAPI *dynCuInit)(unsigned int) = (void *)fn;
        CHECK(dynCuInit(1) == CUDA_ERROR_INVALID_VALUE_);
        CHECK(dynCuInit(0) == init_r);
    }

    void *fn_v1 = NULL, *fn_v2 = NULL;
    CHECK(pCuGetProcAddress("cuMemAlloc", &fn_v1, 2000, 0) == CUDA_SUCCESS_ && fn_v1 != NULL);
    CHECK(pCuGetProcAddress("cuMemAlloc", &fn_v2, 12000, 0) == CUDA_SUCCESS_ && fn_v2 != NULL);
    CHECK(fn_v1 != fn_v2);

    /* Core v2 API bad-pointer probing */
    CHECK(pCuDeviceGet((CUdevice_ *)bad, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuDeviceGetName((char *)bad, 32, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuDeviceTotalMem_v2((size_t *)bad, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuCtxCreate_v2((void **)bad, 0, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuMemAlloc_v2((CUdeviceptr_ *)bad, 64) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuMemcpyHtoD_v2(0, bad, 64) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuModuleLoad((void **)bad, "x.ptx") == CUDA_ERROR_INVALID_VALUE_);
    void *dummy_mod = NULL;
    CHECK(pCuModuleLoad(&dummy_mod, (const char *)bad) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuLaunchKernel(NULL, 1, 1, 1, 1, 1, 1, 0, NULL, NULL, NULL) == CUDA_ERROR_INVALID_HANDLE_);
    /* cuLaunchKernel: reject mutually exclusive kernelParams+extra & bad extra payload/size ptrs */
    {
        void *kp[1] = { NULL };
        void *ex_empty[1] = { NULL };
        CHECK(pCuLaunchKernel((void *)(uintptr_t)0x1, 1, 1, 1, 1, 1, 1, 0, NULL, kp, ex_empty) == CUDA_ERROR_INVALID_VALUE_);
        size_t good_sz = 16;
        /* NULL value for BUFFER_POINTER followed by bad BUFFER_SIZE must NOT stop early */
        void *ex_null_then_bad_sz[5] = { (void *)(uintptr_t)1, NULL, (void *)(uintptr_t)2, bad, NULL };
        CHECK(pCuLaunchKernel((void *)(uintptr_t)0x1, 1, 1, 1, 1, 1, 1, 0, NULL, NULL, ex_null_then_bad_sz) == CUDA_ERROR_INVALID_VALUE_);
        /* Valid size pointer > 0 with bad buffer pointer must fail probing */
        void *ex_bad_buf[5] = { (void *)(uintptr_t)1, bad, (void *)(uintptr_t)2, &good_sz, NULL };
        CHECK(pCuLaunchKernel((void *)(uintptr_t)0x1, 1, 1, 1, 1, 1, 1, 0, NULL, NULL, ex_bad_buf) == CUDA_ERROR_INVALID_VALUE_);
        /* Valid extra buffer+size reaches host check (CUDA_ERROR_NO_DEVICE when headless) */
        uint8_t kbuf[16] = { 0 };
        void *ex_ok[5] = { (void *)(uintptr_t)1, kbuf, (void *)(uintptr_t)2, &good_sz, NULL };
        if (init_r == CUDA_ERROR_NO_DEVICE_)
            CHECK(pCuLaunchKernel((void *)(uintptr_t)0x1, 1, 1, 1, 1, 1, 1, 0, NULL, NULL, ex_ok) == CUDA_ERROR_NO_DEVICE_);
    }
    CHECK(pCuStreamCreate((void **)bad, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuEventCreate((void **)bad, 0) == CUDA_ERROR_INVALID_VALUE_);
    CHECK(pCuEventElapsedTime((float *)bad, NULL, NULL) == CUDA_ERROR_INVALID_VALUE_);

    FreeLibrary(hcu);
}

/* ==================================================================
 *  3. DirectML.dll tests (COM surface + CPU compute execution)
 * ================================================================== */

static const GUID IID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID3D12Device_ = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID IID_IDMLObject_ = { 0xc8263aac, 0x9e0c, 0x4a2d, { 0x9b, 0x8e, 0x00, 0x75, 0x21, 0xa3, 0x31, 0x7c } };
static const GUID IID_IDMLDevice_ = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID IID_IDMLDevice1_ = { 0xa0884f9a, 0xd2be, 0x4355, { 0xaa, 0x5d, 0x59, 0x01, 0x28, 0x1a, 0xd1, 0xd2 } };
static const GUID IID_IDMLDeviceChild_ = { 0x27e83142, 0x8165, 0x49e3, { 0x97, 0x4e, 0x2f, 0xd6, 0x6e, 0x4c, 0xb6, 0x9d } };   /* DirectML.h (CONST-22) */
static const GUID IID_IDMLOperator_ = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID IID_IDMLCompiledOperator_ = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4 } };
static const GUID IID_IDMLOperatorInitializer_ = { 0x427c1113, 0x435c, 0x469c, { 0x86, 0x76, 0x4d, 0x5d, 0xd0, 0x72, 0xf8, 0x13 } };
static const GUID IID_IDMLBindingTable_ = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };
static const GUID IID_IDMLCommandRecorder_ = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53 } };
static const GUID IID_IDMLDebugDevice_ = { 0x7d6f3ac9, 0x394a, 0x4ac3, { 0x92, 0xa7, 0x39, 0x0c, 0xc5, 0x7a, 0x82, 0x17 } };
static const GUID TEST_PRIV_GUID = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

/* DirectML C structs matching Windows ABI */
typedef struct { uint32_t DataType; } DML_FQ_DTYPE;
typedef struct { BOOL IsSupported; } DML_FD_DTYPE;
typedef struct { uint32_t Count; const uint32_t *Levels; } DML_FQ_FL;
typedef struct { uint32_t MaxLevel; } DML_FD_FL;

typedef struct {
    uint32_t DataType;
    uint32_t Flags;
    uint32_t DimensionCount;
    const uint32_t *Sizes;
    const uint32_t *Strides;
    uint64_t TotalTensorSizeInBytes;
    uint32_t GuaranteedBaseOffsetAlignment;
} DML_BUF_TENSOR_DESC;

typedef struct { uint32_t Type; const void *Desc; } DML_TENSOR_DESC_;
typedef struct { float Scale; float Bias; } DML_SCALE_BIAS_;
typedef struct { uint32_t Type; const void *Desc; } DML_OP_DESC_;

typedef struct { const DML_TENSOR_DESC_ *In; const DML_TENSOR_DESC_ *Out; const DML_SCALE_BIAS_ *SB; } DML_ID_DESC;
typedef struct { const DML_TENSOR_DESC_ *A; const DML_TENSOR_DESC_ *B; const DML_TENSOR_DESC_ *Out; } DML_BIN_DESC;
typedef struct { const DML_TENSOR_DESC_ *In; const DML_TENSOR_DESC_ *Out; const DML_SCALE_BIAS_ *SB; float Min; float Max; } DML_CLIP_DESC;
typedef struct { const DML_TENSOR_DESC_ *In; const DML_TENSOR_DESC_ *Out; } DML_SIMPLE_DESC;
typedef struct {
    const DML_TENSOR_DESC_ *A, *B, *C, *Out;
    uint32_t TransA, TransB;
    float Alpha, Beta;
    const DML_OP_DESC_ *FusedAct;
} DML_GEMM_DESC;
typedef struct {
    uint32_t Function;
    const DML_TENSOR_DESC_ *In, *Out;
    uint32_t AxisCount;
    const uint32_t *Axes;
} DML_REDUCE_DESC;

typedef struct {
    uint32_t RequiredDescriptorCount;
    uint64_t TemporaryResourceSize;
    uint64_t PersistentResourceSize;
} DML_BIND_PROPS;

typedef struct {
    void    *Dispatchable;
    SIZE_T   CpuHandle;
    uint64_t GpuHandle;
    uint32_t SizeInDescriptors;
} DML_BT_DESC;

typedef struct {
    void    *Buffer;
    uint64_t Offset;
    uint64_t SizeInBytes;
} DML_BUF_BIND;

typedef struct { uint32_t Type; const void *Desc; } DML_BIND_DESC;

/* DirectML C vtables */
typedef struct IDMLDevice1_C IDMLDevice1_C;
typedef struct IDMLOperator_C IDMLOperator_C;
typedef struct IDMLCompiledOp_C IDMLCompiledOp_C;
typedef struct IDMLOpInit_C IDMLOpInit_C;
typedef struct IDMLBindTable_C IDMLBindTable_C;
typedef struct IDMLCmdRec_C IDMLCmdRec_C;
typedef struct IDMLDebugDev_C IDMLDebugDev_C;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, uint32_t, uint32_t, const void *, uint32_t, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DML_OP_DESC_ *, const GUID *, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, uint32_t, const GUID *, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, uint32_t, void *const *, const GUID *, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, const GUID *, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const DML_BT_DESC *, const GUID *, void **);
    HRESULT (WINAPI *Evict)(void *, uint32_t, void *const *);
    HRESULT (WINAPI *MakeResident)(void *, uint32_t, void *const *);
    HRESULT (WINAPI *GetDeviceRemovedReason)(void *);
    HRESULT (WINAPI *GetParentDevice)(void *, const GUID *, void **);
    HRESULT (WINAPI *CompileGraph)(void *, const void *, uint32_t, const GUID *, void **);
} IDMLDevice1Vtbl;
struct IDMLDevice1_C { const IDMLDevice1Vtbl *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
} IDMLDeviceChildVtbl;
struct IDMLOperator_C { const IDMLDeviceChildVtbl *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    DML_BIND_PROPS *(WINAPI *GetBindingProperties)(void *, DML_BIND_PROPS *);
    HRESULT (WINAPI *Reset)(void *, uint32_t, void *const *);
} IDMLDispatchableVtbl;
struct IDMLCompiledOp_C { const IDMLDispatchableVtbl *v; };
struct IDMLOpInit_C { const IDMLDispatchableVtbl *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *BindInputs)(void *, uint32_t, const DML_BIND_DESC *);
    void    (WINAPI *BindOutputs)(void *, uint32_t, const DML_BIND_DESC *);
    void    (WINAPI *BindTemporaryResource)(void *, const DML_BIND_DESC *);
    void    (WINAPI *BindPersistentResource)(void *, const DML_BIND_DESC *);
    HRESULT (WINAPI *Reset)(void *, const DML_BT_DESC *);
} IDMLBindTableVtbl;
struct IDMLBindTable_C { const IDMLBindTableVtbl *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, uint32_t *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, uint32_t, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *RecordDispatch)(void *, void *, void *, void *);
} IDMLCmdRecVtbl;
struct IDMLCmdRec_C { const IDMLCmdRecVtbl *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetMuteDebugOutput)(void *, BOOL);
} IDMLDebugDevVtbl;
struct IDMLDebugDev_C { const IDMLDebugDevVtbl *v; };

/* ---- Mock D3D12 COM objects ---- */

typedef struct MockD3D12Dev {
    const void *vtbl;
    LONG refs;
} MockD3D12Dev;

static HRESULT WINAPI mock_dev_qi(void *self, const GUID *iid, void **out)
{
    MockD3D12Dev *d = (MockD3D12Dev *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(iid, &IID_IUnknown_, 16) == 0 || memcmp(iid, &IID_ID3D12Device_, 16) == 0) {
        InterlockedIncrement(&d->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_dev_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)self)->refs); }
static ULONG WINAPI mock_dev_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)self)->refs); }
static const void *g_mock_dev_vtbl[] = {
    (void *)mock_dev_qi, (void *)mock_dev_addref, (void *)mock_dev_release
};

typedef struct MockD3D12Queue {
    const void *vtbl;
    LONG refs;
    MockD3D12Dev *dev;
} MockD3D12Queue;

static HRESULT WINAPI mock_q_qi(void *self, const GUID *iid, void **out)
{
    MockD3D12Queue *q = (MockD3D12Queue *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(iid, &IID_IUnknown_, 16) == 0) { InterlockedIncrement(&q->refs); *out = self; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_q_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Queue *)self)->refs); }
static ULONG WINAPI mock_q_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Queue *)self)->refs); }
static HRESULT WINAPI mock_q_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mock_q_getdev(void *self, const GUID *iid, void **out)
{
    MockD3D12Queue *q = (MockD3D12Queue *)self;
    return mock_dev_qi(q->dev, iid, out);
}
static const void *g_mock_q_vtbl[] = {
    (void *)mock_q_qi, (void *)mock_q_addref, (void *)mock_q_release,
    (void *)mock_q_stub, (void *)mock_q_stub, (void *)mock_q_stub, (void *)mock_q_stub,
    (void *)mock_q_getdev
};

typedef struct MockD3D12Res {
    const void *vtbl;
    LONG refs;
    void *buf;
    int map_count;
    int unmap_count;
    SIZE_T last_unmap_begin;
    SIZE_T last_unmap_end;
} MockD3D12Res;

typedef struct { SIZE_T Begin; SIZE_T End; } MOCK_D3D12_RANGE;

static HRESULT WINAPI mock_res_qi(void *self, const GUID *iid, void **out)
{
    MockD3D12Res *r = (MockD3D12Res *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(iid, &IID_IUnknown_, 16) == 0) { InterlockedIncrement(&r->refs); *out = self; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_res_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Res *)self)->refs); }
static ULONG WINAPI mock_res_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Res *)self)->refs); }
static HRESULT WINAPI mock_res_map(void *self, uint32_t sub, const void *range, void **pp)
{
    (void)sub; (void)range;
    MockD3D12Res *r = (MockD3D12Res *)self;
    r->map_count++;
    *pp = r->buf;
    return S_OK;
}
static void WINAPI mock_res_unmap(void *self, uint32_t sub, const void *range)
{
    (void)sub;
    MockD3D12Res *r = (MockD3D12Res *)self;
    r->unmap_count++;
    if (range) {
        const MOCK_D3D12_RANGE *rg = (const MOCK_D3D12_RANGE *)range;
        r->last_unmap_begin = rg->Begin;
        r->last_unmap_end = rg->End;
    }
}
static const void *g_mock_res_vtbl[] = {
    (void *)mock_res_qi, (void *)mock_res_addref, (void *)mock_res_release,
    (void *)mock_q_stub, (void *)mock_q_stub, (void *)mock_q_stub, (void *)mock_q_stub, (void *)mock_q_stub,
    (void *)mock_res_map, (void *)mock_res_unmap
};

static void make_tensor(DML_BUF_TENSOR_DESC *bd, DML_TENSOR_DESC_ *td,
                        uint32_t dtype, uint32_t ndim, const uint32_t *sizes, uint64_t bytes)
{
    memset(bd, 0, sizeof(*bd));
    bd->DataType = dtype;
    bd->DimensionCount = ndim;
    bd->Sizes = sizes;
    bd->TotalTensorSizeInBytes = bytes;
    td->Type = 1; /* DML_TENSOR_TYPE_BUFFER */
    td->Desc = bd;
}

static void run_dml_op(IDMLDevice1_C *dev, IDMLCmdRec_C *rec, void *cmdlist,
                       const DML_OP_DESC_ *op_desc,
                       uint32_t n_in, MockD3D12Res **in_res, const uint64_t *in_bytes,
                       MockD3D12Res *out_res, uint64_t out_bytes)
{
    IDMLOperator_C *op = NULL;
    CHECK(dev->v->CreateOperator(dev, op_desc, &IID_IDMLOperator_, (void **)&op) == S_OK && op != NULL);
    if (!op) return;

    IDMLCompiledOp_C *co = NULL;
    CHECK(dev->v->CompileOperator(dev, op, 0, &IID_IDMLCompiledOperator_, (void **)&co) == S_OK && co != NULL);
    op->v->Release(op);
    if (!co) return;

    DML_BIND_PROPS props = { 0xdead, 0xdead, 0xdead };
    DML_BIND_PROPS *pret = co->v->GetBindingProperties(co, &props);
    CHECK(pret == &props && props.RequiredDescriptorCount >= n_in + 1);

    void *co_arr[1] = { co };
    IDMLOpInit_C *init = NULL;
    CHECK(dev->v->CreateOperatorInitializer(dev, 1, co_arr, &IID_IDMLOperatorInitializer_, (void **)&init) == S_OK && init != NULL);
    if (init) {
        DML_BIND_PROPS ip = { 0 };
        CHECK(init->v->GetBindingProperties(init, &ip) == &ip && ip.RequiredDescriptorCount >= 1);
        CHECK(init->v->Reset(init, 1, co_arr) == S_OK);
    }

    DML_BT_DESC btd = { co, 0, 0, props.RequiredDescriptorCount };
    IDMLBindTable_C *bt = NULL;
    CHECK(dev->v->CreateBindingTable(dev, &btd, &IID_IDMLBindingTable_, (void **)&bt) == S_OK && bt != NULL);
    if (bt) {
        if (init) {
            DML_BT_DESC ibtd = { init, 0, 0, 4 };
            CHECK(bt->v->Reset(bt, &ibtd) == S_OK);
            rec->v->RecordDispatch(rec, cmdlist, init, bt);
            CHECK(bt->v->Reset(bt, &btd) == S_OK);
        }

        DML_BUF_BIND in_bb[4];
        DML_BIND_DESC in_bd[4];
        for (uint32_t i = 0; i < n_in; ++i) {
            in_bb[i].Buffer = in_res[i];
            in_bb[i].Offset = 0;
            in_bb[i].SizeInBytes = in_bytes[i];
            in_bd[i].Type = in_res[i] ? 1 : 0;
            in_bd[i].Desc = in_res[i] ? &in_bb[i] : NULL;
        }
        bt->v->BindInputs(bt, n_in, in_bd);

        DML_BUF_BIND out_bb = { out_res, 0, out_bytes };
        DML_BIND_DESC out_bd = { 1, &out_bb };
        bt->v->BindOutputs(bt, 1, &out_bd);

        rec->v->RecordDispatch(rec, cmdlist, co, bt);
        CHECK(bt->v->Reset(bt, NULL) == S_OK);
        bt->v->Release(bt);
    }

    if (init) init->v->Release(init);
    co->v->Release(co);
}

static void test_directml(void *bad)
{
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL);
    if (!hdml) return;

    HRESULT (WINAPI *pCreateDev)(void *, uint32_t, const GUID *, void **) =
        (void *)GetProcAddress(hdml, "DMLCreateDevice");
    HRESULT (WINAPI *pCreateDev1)(void *, uint32_t, uint32_t, const GUID *, void **) =
        (void *)GetProcAddress(hdml, "DMLCreateDevice1");
    HRESULT (WINAPI *pCreateFromQ)(void *, uint32_t, const GUID *, void **) =
        (void *)GetProcAddress(hdml, "DMLCreateDeviceFromD3D12CommandQueue");

    CHECK(pCreateDev && pCreateDev1 && pCreateFromQ);
    if (!pCreateDev) { FreeLibrary(hdml); return; }

    MockD3D12Dev mock_dev = { g_mock_dev_vtbl, 1 };
    MockD3D12Queue mock_q = { g_mock_q_vtbl, 1, &mock_dev };
    MockD3D12Dev mock_cl  = { g_mock_dev_vtbl, 1 };

    /* Bad-pointer & invalid-arg probing */
    void *out = (void *)(uintptr_t)0xdead;
    CHECK(pCreateDev(&mock_dev, 0, &IID_IDMLDevice_, NULL) == E_POINTER);
    CHECK(pCreateDev(&mock_dev, 0, &IID_IDMLDevice_, (void **)bad) == E_POINTER);
    CHECK(pCreateDev(&mock_dev, 0, (const GUID *)bad, &out) == E_POINTER && out == NULL);
    CHECK(pCreateDev(NULL, 0, &IID_IDMLDevice_, &out) == E_INVALIDARG && out == NULL);
    CHECK(pCreateDev(bad, 0, &IID_IDMLDevice_, &out) == E_INVALIDARG && out == NULL);
    CHECK(pCreateDev(&mock_dev, 0xFF, &IID_IDMLDevice_, &out) == E_INVALIDARG && out == NULL);
    CHECK(pCreateDev1(&mock_dev, 0, 0x9000, &IID_IDMLDevice1_, &out) == (HRESULT)0x887A0004u);
    CHECK(pCreateFromQ(bad, 0, &IID_IDMLDevice_, &out) == E_INVALIDARG && out == NULL);

    /* DMLCreateDevice without FLAG_DEBUG: IDMLDebugDevice returns E_NOINTERFACE */
    IDMLDevice1_C *dev_nodbg = NULL;
    CHECK(pCreateDev(&mock_dev, 0, &IID_IDMLDevice_, (void **)&dev_nodbg) == S_OK && dev_nodbg != NULL);
    if (dev_nodbg) {
        void *dbg = NULL;
        CHECK(dev_nodbg->v->QI(dev_nodbg, &IID_IDMLDebugDevice_, &dbg) == E_NOINTERFACE && dbg == NULL);
        dev_nodbg->v->Release(dev_nodbg);
    }

    /* DMLCreateDeviceFromD3D12CommandQueue */
    IDMLDevice1_C *dev_q = NULL;
    CHECK(pCreateFromQ(&mock_q, 0, &IID_IDMLDevice_, (void **)&dev_q) == S_OK && dev_q != NULL);
    if (dev_q) dev_q->v->Release(dev_q);

    /* DMLCreateDevice1 with FLAG_DEBUG + IDMLDevice1 + IDMLDebugDevice */
    IDMLDevice1_C *dev = NULL;
    CHECK(pCreateDev1(&mock_dev, 1 /* DEBUG */, 0x5000 /* FL 5.0 */, &IID_IDMLDevice1_, (void **)&dev) == S_OK && dev != NULL);
    if (!dev) { FreeLibrary(hdml); return; }

    IDMLDebugDev_C *dbg = NULL;
    CHECK(dev->v->QI(dev, &IID_IDMLDebugDevice_, (void **)&dbg) == S_OK && dbg != NULL);
    if (dbg) {
        dbg->v->SetMuteDebugOutput(dbg, TRUE);
        IDMLDevice1_C *dev_back = NULL;
        CHECK(dbg->v->QI(dbg, &IID_IDMLDevice1_, (void **)&dev_back) == S_OK && dev_back == dev);
        if (dev_back) dev_back->v->Release(dev_back);
        /* COM identity rule: QI(IID_IUnknown) on IDMLDebugDevice must match IDMLDevice's IUnknown */
        void *unk_dev = NULL, *unk_dbg = NULL;
        CHECK(dev->v->QI(dev, &IID_IUnknown_, &unk_dev) == S_OK && unk_dev != NULL);
        CHECK(dbg->v->QI(dbg, &IID_IUnknown_, &unk_dbg) == S_OK && unk_dbg == unk_dev);
        if (unk_dbg) ((IDMLDevice1_C *)unk_dbg)->v->Release(unk_dbg);
        if (unk_dev) ((IDMLDevice1_C *)unk_dev)->v->Release(unk_dev);
        dbg->v->Release(dbg);
    }

    /* GetParentDevice & GetDeviceRemovedReason */
    CHECK(dev->v->GetDeviceRemovedReason(dev) == S_OK);
    void *parent = NULL;
    CHECK(dev->v->GetParentDevice(dev, &IID_ID3D12Device_, &parent) == S_OK && parent == &mock_dev);
    if (parent) mock_dev_release(parent);

    /* Private data & SetName */
    const uint32_t magic = 0xCAFEBABEu;
    uint32_t rd = 0, rsz = 0;
    CHECK(dev->v->SetPrivateData(dev, &TEST_PRIV_GUID, sizeof(magic), &magic) == S_OK);
    CHECK(dev->v->GetPrivateData(dev, &TEST_PRIV_GUID, &rsz, NULL) == S_OK && rsz == sizeof(magic));
    rsz = 2;
    CHECK(dev->v->GetPrivateData(dev, &TEST_PRIV_GUID, &rsz, &rd) == (HRESULT)0x887A0003u /* MORE_DATA */ && rsz == 4);
    CHECK(dev->v->GetPrivateData(dev, &TEST_PRIV_GUID, &rsz, &rd) == S_OK && rd == magic);
    CHECK(dev->v->SetPrivateData(dev, &TEST_PRIV_GUID, 0, NULL) == S_OK);
    CHECK(dev->v->GetPrivateData(dev, &TEST_PRIV_GUID, &rsz, NULL) == (HRESULT)0x887A0002u /* NOT_FOUND */);
    CHECK(dev->v->SetName(dev, L"TitaniaDMLDevice") == S_OK);
    CHECK(dev->v->SetName(dev, (const WCHAR *)bad) == E_INVALIDARG);

    /* CheckFeatureSupport: TENSOR_DATA_TYPE_SUPPORT & FEATURE_LEVELS */
    DML_FQ_DTYPE qdt = { 1 /* FLOAT32 */ };
    DML_FD_DTYPE ddt = { FALSE };
    CHECK(dev->v->CheckFeatureSupport(dev, 0, sizeof(qdt), &qdt, sizeof(ddt), &ddt) == S_OK && ddt.IsSupported == TRUE);
    qdt.DataType = 2; /* FLOAT16 */
    CHECK(dev->v->CheckFeatureSupport(dev, 0, sizeof(qdt), &qdt, sizeof(ddt), &ddt) == S_OK && ddt.IsSupported == TRUE);
    qdt.DataType = 0; /* UNKNOWN */
    CHECK(dev->v->CheckFeatureSupport(dev, 0, sizeof(qdt), &qdt, sizeof(ddt), &ddt) == S_OK && ddt.IsSupported == FALSE);
    CHECK(dev->v->CheckFeatureSupport(dev, 0, sizeof(qdt), bad, sizeof(ddt), &ddt) == E_INVALIDARG);
    CHECK(dev->v->CheckFeatureSupport(dev, 0, sizeof(qdt), &qdt, sizeof(ddt), bad) == E_INVALIDARG);

    const uint32_t req_fls[] = { 0x1000, 0x3000, 0x5000, 0x6000 };
    DML_FQ_FL qfl = { 4, req_fls };
    DML_FD_FL dfl = { 0 };
    CHECK(dev->v->CheckFeatureSupport(dev, 1, sizeof(qfl), &qfl, sizeof(dfl), &dfl) == S_OK && dfl.MaxLevel == 0x6000);
    const uint32_t unsup_fls[] = { 0x9000 };
    DML_FQ_FL qfl_bad = { 1, unsup_fls };
    CHECK(dev->v->CheckFeatureSupport(dev, 1, sizeof(qfl_bad), &qfl_bad, sizeof(dfl), &dfl) == (HRESULT)0x887A0004u);

    /* CommandRecorder & Compute Operator Verification */
    IDMLCmdRec_C *rec = NULL;
    CHECK(dev->v->CreateCommandRecorder(dev, &IID_IDMLCommandRecorder_, (void **)&rec) == S_OK && rec != NULL);
    if (rec) {
        IDMLDevice1_C *got_dev = NULL;
        CHECK(rec->v->GetDevice(rec, &IID_IDMLDevice1_, (void **)&got_dev) == S_OK && got_dev == dev);
        if (got_dev) got_dev->v->Release(got_dev);

        /* 1. Identity with ScaleBias (2.0 * x + 1.0) */
        {
            float in_buf[4] = { 1.0f, 2.0f, -3.0f, 4.0f }, out_buf[4] = { 0 };
            MockD3D12Res r_in = { g_mock_res_vtbl, 1, in_buf, 0, 0 };
            MockD3D12Res r_out = { g_mock_res_vtbl, 1, out_buf, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 1, 4 };
            DML_BUF_TENSOR_DESC bdi, bdo; DML_TENSOR_DESC_ tdi, tdo;
            make_tensor(&bdi, &tdi, 1, 4, dims, sizeof(in_buf));
            make_tensor(&bdo, &tdo, 1, 4, dims, sizeof(out_buf));
            DML_SCALE_BIAS_ sb = { 2.0f, 1.0f };
            DML_ID_DESC idd = { &tdi, &tdo, &sb };
            DML_OP_DESC_ opd = { 1 /* IDENTITY */, &idd };
            MockD3D12Res *ins[1] = { &r_in };
            uint64_t ib[1] = { sizeof(in_buf) };
            run_dml_op(dev, rec, &mock_cl, &opd, 1, ins, ib, &r_out, sizeof(out_buf));
            CHECK_NEAR(out_buf[0], 3.0f); CHECK_NEAR(out_buf[1], 5.0f);
            CHECK_NEAR(out_buf[2], -5.0f); CHECK_NEAR(out_buf[3], 9.0f);
            CHECK(r_in.refs == 1 && r_out.refs == 1);
            CHECK(r_in.map_count == 1 && r_in.unmap_count == 1);
        }

        /* 2. ElementWise Add */
        {
            float a[4] = { 1, 2, 3, 4 }, b[4] = { 10, 20, 30, 40 }, out_buf[4] = { 0 };
            MockD3D12Res ra = { g_mock_res_vtbl, 1, a, 0, 0 };
            MockD3D12Res rb = { g_mock_res_vtbl, 1, b, 0, 0 };
            MockD3D12Res ro = { g_mock_res_vtbl, 1, out_buf, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 1, 4 };
            DML_BUF_TENSOR_DESC bda, bdb, bdo; DML_TENSOR_DESC_ tda, tdb, tdo;
            make_tensor(&bda, &tda, 1, 4, dims, sizeof(a));
            make_tensor(&bdb, &tdb, 1, 4, dims, sizeof(b));
            make_tensor(&bdo, &tdo, 1, 4, dims, sizeof(out_buf));
            DML_BIN_DESC bind = { &tda, &tdb, &tdo };
            DML_OP_DESC_ opd = { 4 /* ADD */, &bind };
            MockD3D12Res *ins[2] = { &ra, &rb };
            uint64_t ib[2] = { sizeof(a), sizeof(b) };
            run_dml_op(dev, rec, &mock_cl, &opd, 2, ins, ib, &ro, sizeof(out_buf));
            CHECK_NEAR(out_buf[0], 11.0f); CHECK_NEAR(out_buf[1], 22.0f);
            CHECK_NEAR(out_buf[2], 33.0f); CHECK_NEAR(out_buf[3], 44.0f);
            CHECK(ra.refs == 1 && rb.refs == 1 && ro.refs == 1);
        }

        /* 3. Activation ReLU + Clip */
        {
            float in_buf[4] = { -2.0f, 0.0f, 3.0f, -5.0f }, out_buf[4] = { 0 };
            MockD3D12Res r_in = { g_mock_res_vtbl, 1, in_buf, 0, 0 };
            MockD3D12Res r_out = { g_mock_res_vtbl, 1, out_buf, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 1, 4 };
            DML_BUF_TENSOR_DESC bdi, bdo; DML_TENSOR_DESC_ tdi, tdo;
            make_tensor(&bdi, &tdi, 1, 4, dims, sizeof(in_buf));
            make_tensor(&bdo, &tdo, 1, 4, dims, sizeof(out_buf));
            DML_SIMPLE_DESC sd = { &tdi, &tdo };
            DML_OP_DESC_ opd = { 44 /* RELU */, &sd };
            MockD3D12Res *ins[1] = { &r_in }; uint64_t ib[1] = { sizeof(in_buf) };
            run_dml_op(dev, rec, &mock_cl, &opd, 1, ins, ib, &r_out, sizeof(out_buf));
            CHECK_NEAR(out_buf[0], 0.0f); CHECK_NEAR(out_buf[1], 0.0f);
            CHECK_NEAR(out_buf[2], 3.0f); CHECK_NEAR(out_buf[3], 0.0f);

            DML_CLIP_DESC cd = { &tdi, &tdo, NULL, -1.0f, 2.0f };
            DML_OP_DESC_ op_clip = { 8 /* CLIP */, &cd };
            run_dml_op(dev, rec, &mock_cl, &op_clip, 1, ins, ib, &r_out, sizeof(out_buf));
            CHECK_NEAR(out_buf[0], -1.0f); CHECK_NEAR(out_buf[1], 0.0f);
            CHECK_NEAR(out_buf[2], 2.0f);  CHECK_NEAR(out_buf[3], -1.0f);
        }

        /* 4. GEMM (2x2 * 2x2 + C with fused ReLU) */
        {
            float A[4] = { 1, 2, 3, 4 }, B[4] = { 5, 6, 7, 8 }, C[4] = { -100, 1, 0, -10 }, O[4] = { 0 };
            /* A*B = [19, 22; 43, 50]; + C = [-81, 23; 43, 40]; ReLU -> [0, 23; 43, 40] */
            MockD3D12Res ra = { g_mock_res_vtbl, 1, A, 0, 0 };
            MockD3D12Res rb = { g_mock_res_vtbl, 1, B, 0, 0 };
            MockD3D12Res rc = { g_mock_res_vtbl, 1, C, 0, 0 };
            MockD3D12Res ro = { g_mock_res_vtbl, 1, O, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 2, 2 };
            DML_BUF_TENSOR_DESC bda, bdb, bdc, bdo; DML_TENSOR_DESC_ tda, tdb, tdc, tdo;
            make_tensor(&bda, &tda, 1, 4, dims, sizeof(A));
            make_tensor(&bdb, &tdb, 1, 4, dims, sizeof(B));
            make_tensor(&bdc, &tdc, 1, 4, dims, sizeof(C));
            make_tensor(&bdo, &tdo, 1, 4, dims, sizeof(O));
            DML_SIMPLE_DESC relu_sd = { NULL, NULL };
            DML_OP_DESC_ fused = { 44 /* RELU */, &relu_sd };
            DML_GEMM_DESC gd = { &tda, &tdb, &tdc, &tdo, 0, 0, 1.0f, 1.0f, &fused };
            DML_OP_DESC_ opd = { 54 /* GEMM */, &gd };
            MockD3D12Res *ins[3] = { &ra, &rb, &rc };
            uint64_t ib[3] = { sizeof(A), sizeof(B), sizeof(C) };
            run_dml_op(dev, rec, &mock_cl, &opd, 3, ins, ib, &ro, sizeof(O));
            CHECK_NEAR(O[0], 0.0f);  CHECK_NEAR(O[1], 23.0f);
            CHECK_NEAR(O[2], 43.0f); CHECK_NEAR(O[3], 40.0f);
            CHECK(ra.refs == 1 && rb.refs == 1 && rc.refs == 1 && ro.refs == 1);
        }

        /* 5. Reduce SUM along axis 3 of [1,1,2,3] -> [1,1,2,1] */
        {
            float in_buf[6] = { 1, 2, 3, 4, 5, 6 }, out_buf[2] = { 0 };
            MockD3D12Res r_in = { g_mock_res_vtbl, 1, in_buf, 0, 0 };
            MockD3D12Res r_out = { g_mock_res_vtbl, 1, out_buf, 0, 0 };
            const uint32_t idims[4] = { 1, 1, 2, 3 }, odims[4] = { 1, 1, 2, 1 }, axes[1] = { 3 };
            DML_BUF_TENSOR_DESC bdi, bdo; DML_TENSOR_DESC_ tdi, tdo;
            make_tensor(&bdi, &tdi, 1, 4, idims, sizeof(in_buf));
            make_tensor(&bdo, &tdo, 1, 4, odims, sizeof(out_buf));
            DML_REDUCE_DESC rd_desc = { 10 /* SUM */, &tdi, &tdo, 1, axes };
            DML_OP_DESC_ opd = { 55 /* REDUCE */, &rd_desc };
            MockD3D12Res *ins[1] = { &r_in }; uint64_t ib[1] = { sizeof(in_buf) };
            run_dml_op(dev, rec, &mock_cl, &opd, 1, ins, ib, &r_out, sizeof(out_buf));
            CHECK_NEAR(out_buf[0], 6.0f); CHECK_NEAR(out_buf[1], 15.0f);
        }

        /* 6. Cast FLOAT32 -> INT32 */
        {
            float in_buf[4] = { 1.0f, -7.0f, 42.0f, 0.0f };
            int32_t out_buf[4] = { 99, 99, 99, 99 };
            MockD3D12Res r_in = { g_mock_res_vtbl, 1, in_buf, 0, 0 };
            MockD3D12Res r_out = { g_mock_res_vtbl, 1, out_buf, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 1, 4 };
            DML_BUF_TENSOR_DESC bdi, bdo; DML_TENSOR_DESC_ tdi, tdo;
            make_tensor(&bdi, &tdi, 1 /* FLOAT32 */, 4, dims, sizeof(in_buf));
            make_tensor(&bdo, &tdo, 6 /* INT32 */,   4, dims, sizeof(out_buf));
            DML_SIMPLE_DESC cd = { &tdi, &tdo };
            DML_OP_DESC_ opd = { 61 /* CAST */, &cd };
            MockD3D12Res *ins[1] = { &r_in }; uint64_t ib[1] = { sizeof(in_buf) };
            run_dml_op(dev, rec, &mock_cl, &opd, 1, ins, ib, &r_out, sizeof(out_buf));
            CHECK(out_buf[0] == 1 && out_buf[1] == -7 && out_buf[2] == 42 && out_buf[3] == 0);
        }

        /* Bad-pointer probing on operator/binding creation and child COM QueryInterface */
        void *tmp_out = (void *)(uintptr_t)0xdead;
        CHECK(dev->v->CreateOperator(dev, (const DML_OP_DESC_ *)bad, &IID_IDMLOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);
        CHECK(dev->v->CompileOperator(dev, NULL, 0, &IID_IDMLCompiledOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);
        CHECK(dev->v->CreateBindingTable(dev, (const DML_BT_DESC *)bad, &IID_IDMLBindingTable_, &tmp_out) == E_POINTER && tmp_out == NULL);
        CHECK(rec->v->QI(rec, (const GUID *)bad, &tmp_out) == E_POINTER && tmp_out == NULL);
        CHECK(rec->v->QI(rec, &IID_IDMLCommandRecorder_, (void **)bad) == E_POINTER);

        /* Review regression checks:
         * (a) Stride-0 broadcast tensor (4-byte scalar broadcast to 4 floats) + suballocated output offset Unmap range
         * (b) GEMM [1,1,2,2] with [1,1,2,1] column-broadcast C (M == N == 2!) + invalid GEMM/REDUCE shape rejection
         * (c) Huge/overflowing stride & binding size rejection (no OOB write / no i386 size_t truncation) */
        {
            /* (a) Stride-0 broadcast Add + output at byte offset 16 */
            float a_vec[4] = { 10, 20, 30, 40 };
            float b_scalar[1] = { 5.0f };
            float out_arena[8] = { -1, -1, -1, -1, 0, 0, 0, 0 };
            MockD3D12Res ra = { g_mock_res_vtbl, 1, a_vec, 0, 0, 0, 0 };
            MockD3D12Res rb = { g_mock_res_vtbl, 1, b_scalar, 0, 0, 0, 0 };
            MockD3D12Res ro = { g_mock_res_vtbl, 1, out_arena, 0, 0, 0, 0 };
            const uint32_t dims[4] = { 1, 1, 1, 4 };
            const uint32_t zero_strides[4] = { 0, 0, 0, 0 };
            DML_BUF_TENSOR_DESC bda, bdb, bdo; DML_TENSOR_DESC_ tda, tdb, tdo;
            make_tensor(&bda, &tda, 1, 4, dims, sizeof(a_vec));
            make_tensor(&bdb, &tdb, 1, 4, dims, sizeof(b_scalar));
            bdb.Strides = zero_strides;
            make_tensor(&bdo, &tdo, 1, 4, dims, 4 * sizeof(float));
            DML_BIN_DESC bind = { &tda, &tdb, &tdo };
            DML_OP_DESC_ opd = { 4 /* ADD */, &bind };
            IDMLOperator_C *op = NULL; IDMLCompiledOp_C *co = NULL; IDMLBindTable_C *bt = NULL;
            CHECK(dev->v->CreateOperator(dev, &opd, &IID_IDMLOperator_, (void **)&op) == S_OK && op);
            if (op) {
                CHECK(op->v->QI(op, (const GUID *)bad, &tmp_out) == E_POINTER && tmp_out == NULL);
                CHECK(op->v->QI(op, &IID_IDMLDeviceChild_, &tmp_out) == S_OK && tmp_out == op);
                if (tmp_out) op->v->Release(op);
                CHECK(dev->v->CompileOperator(dev, op, 0, &IID_IDMLCompiledOperator_, (void **)&co) == S_OK && co);
                op->v->Release(op);
            }
            if (co) {
                DML_BT_DESC btd = { co, 0, 0, 4 };
                CHECK(dev->v->CreateBindingTable(dev, &btd, &IID_IDMLBindingTable_, (void **)&bt) == S_OK && bt);
                if (bt) {
                    DML_BUF_BIND in_bb[2] = { { &ra, 0, sizeof(a_vec) }, { &rb, 0, sizeof(b_scalar) } };
                    DML_BIND_DESC in_bd[2] = { { 1, &in_bb[0] }, { 1, &in_bb[1] } };
                    DML_BUF_BIND out_bb = { &ro, 16, 16 };
                    DML_BIND_DESC out_bd = { 1, &out_bb };
                    bt->v->BindInputs(bt, 2, in_bd);
                    bt->v->BindOutputs(bt, 1, &out_bd);
                    rec->v->RecordDispatch(rec, &mock_cl, co, bt);
                    /* Sentinel prefix untouched, offset 16..32 written and flushed */
                    CHECK_NEAR(out_arena[0], -1.0f); CHECK_NEAR(out_arena[3], -1.0f);
                    CHECK_NEAR(out_arena[4], 15.0f); CHECK_NEAR(out_arena[5], 25.0f);
                    CHECK_NEAR(out_arena[6], 35.0f); CHECK_NEAR(out_arena[7], 45.0f);
                    CHECK(ro.last_unmap_begin == 16 && ro.last_unmap_end == 32);

                    /* Huge 4 GiB size on bad buffer must be rejected safely without faulting (no i386 size_t truncation) */
                    MockD3D12Res rbad = { g_mock_res_vtbl, 1, bad, 0, 0, 0, 0 };
                    DML_BUF_BIND huge_bb = { &rbad, 0, 0x100000000ULL };
                    DML_BIND_DESC huge_bd = { 1, &huge_bb };
                    bt->v->BindOutputs(bt, 1, &huge_bd);
                    rec->v->RecordDispatch(rec, &mock_cl, co, bt);
                    CHECK(rbad.map_count == rbad.unmap_count);
                    if (sizeof(void *) == 4) CHECK(rbad.map_count == 0);
                    /* Overflowing offset + size rejected before Map on both arches */
                    MockD3D12Res rovf = { g_mock_res_vtbl, 1, out_arena, 0, 0, 0, 0 };
                    DML_BUF_BIND ovf_bb = { &rovf, 0xFFFFFFFFFFFFFFF0ULL, 32 };
                    DML_BIND_DESC ovf_bd = { 1, &ovf_bb };
                    bt->v->BindOutputs(bt, 1, &ovf_bd);
                    rec->v->RecordDispatch(rec, &mock_cl, co, bt);
                    CHECK(rovf.map_count == 0);
                    bt->v->Release(bt);
                }
                co->v->Release(co);
            }
        }

        /* (b) GEMM with [1,1,2,1] column-broadcast C when M == N == 2 */
        {
            float A[4] = { 1, 0, 0, 1 }, B[4] = { 2, 3, 4, 5 }, C_col[2] = { 10, 100 }, O[4] = { 0 };
            /* Row 0 adds 10 -> [12, 13]; Row 1 adds 100 -> [104, 105] */
            MockD3D12Res ra = { g_mock_res_vtbl, 1, A, 0, 0, 0, 0 };
            MockD3D12Res rb = { g_mock_res_vtbl, 1, B, 0, 0, 0, 0 };
            MockD3D12Res rc = { g_mock_res_vtbl, 1, C_col, 0, 0, 0, 0 };
            MockD3D12Res ro = { g_mock_res_vtbl, 1, O, 0, 0, 0, 0 };
            const uint32_t d22[4] = { 1, 1, 2, 2 }, d21[4] = { 1, 1, 2, 1 };
            DML_BUF_TENSOR_DESC bda, bdb, bdc, bdo; DML_TENSOR_DESC_ tda, tdb, tdc, tdo;
            make_tensor(&bda, &tda, 1, 4, d22, sizeof(A));
            make_tensor(&bdb, &tdb, 1, 4, d22, sizeof(B));
            make_tensor(&bdc, &tdc, 1, 4, d21, sizeof(C_col));
            make_tensor(&bdo, &tdo, 1, 4, d22, sizeof(O));
            DML_GEMM_DESC gd = { &tda, &tdb, &tdc, &tdo, 0, 0, 1.0f, 1.0f, NULL };
            DML_OP_DESC_ opd = { 54 /* GEMM */, &gd };
            MockD3D12Res *ins[3] = { &ra, &rb, &rc };
            uint64_t ib[3] = { sizeof(A), sizeof(B), sizeof(C_col) };
            run_dml_op(dev, rec, &mock_cl, &opd, 3, ins, ib, &ro, sizeof(O));
            CHECK_NEAR(O[0], 12.0f);  CHECK_NEAR(O[1], 13.0f);
            CHECK_NEAR(O[2], 104.0f); CHECK_NEAR(O[3], 105.0f);

            /* Invalid GEMM shape (K mismatch) & bad FusedActivation->Desc rejected */
            const uint32_t d23[4] = { 1, 1, 2, 3 };
            DML_BUF_TENSOR_DESC bd_bad; DML_TENSOR_DESC_ td_bad;
            make_tensor(&bd_bad, &td_bad, 1, 4, d23, 24);
            DML_GEMM_DESC gd_k = { &tda, &td_bad, NULL, &tdo, 0, 0, 1.0f, 0.0f, NULL };
            DML_OP_DESC_ op_k = { 54, &gd_k };
            CHECK(dev->v->CreateOperator(dev, &op_k, &IID_IDMLOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);

            DML_OP_DESC_ bad_fa = { 40 /* LINEAR */, bad };
            DML_GEMM_DESC gd_fa = { &tda, &tdb, NULL, &tdo, 0, 0, 1.0f, 0.0f, &bad_fa };
            DML_OP_DESC_ op_fa = { 54, &gd_fa };
            CHECK(dev->v->CreateOperator(dev, &op_fa, &IID_IDMLOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);

            /* Invalid REDUCE output shape & overflowing custom output stride rejected */
            const uint32_t ax3[1] = { 3 };
            DML_REDUCE_DESC r_bad_shape = { 10, &tda, &tdo /* dim3 != 1 */, 1, ax3 };
            DML_OP_DESC_ op_rs = { 55, &r_bad_shape };
            CHECK(dev->v->CreateOperator(dev, &op_rs, &IID_IDMLOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);

            const uint32_t huge_strides[4] = { 0x40000000u, 0x40000000u, 0x40000000u, 1 };
            DML_BUF_TENSOR_DESC bd_ovf; DML_TENSOR_DESC_ td_ovf;
            make_tensor(&bd_ovf, &td_ovf, 1, 4, d21, 8);
            bd_ovf.Strides = huge_strides;
            DML_REDUCE_DESC r_ovf = { 10, &tda, &td_ovf, 1, ax3 };
            DML_OP_DESC_ op_ro = { 55, &r_ovf };
            CHECK(dev->v->CreateOperator(dev, &op_ro, &IID_IDMLOperator_, &tmp_out) == E_INVALIDARG && tmp_out == NULL);
        }

        rec->v->Release(rec);
    }

    dev->v->Release(dev);
    /* Verify clean COM teardown: mock_dev refcount returned to initial 1 */
    CHECK(mock_dev.refs == 1);
    CHECK(mock_q.refs == 1);

    FreeLibrary(hdml);
}

int main(void)
{
    void *bad = alloc_bad_ptr();
    CHECK(bad != NULL);
    if (!bad) return 1;

    test_opencl(bad);
    test_nvcuda(bad);
    test_directml(bad);

    VirtualFree(bad, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_P7A_GPU_COMPUTE_1440 FAIL: %d failures\n", g_fails);
        return 1;
    }
    printf("TEST_P7A_GPU_COMPUTE_1440 OK\n");
    return 0;
}
