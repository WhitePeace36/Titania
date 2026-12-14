/*
 * sweep12_oracle.c - Media / WIC / DirectWrite / Software DXGI-D3D11 Oracle
 *
 * Covers 4 deterministic, headless CI-safe Windows 11 10.0.26100 subsystems:
 *   1. DirectWrite (dwrite.dll): factory, font collection, text format, text layout,
 *      font file reference, typography
 *   2. WIC (windowscodecs.dll): factory/proxy, bitmap, lock, copy, format converter,
 *      scaler, clipper, flip-rotator, stream, PNG/BMP decode & encode round-trip
 *   3. Media Foundation (mfplat.dll): startup/shutdown, IMFAttributes full CRUD,
 *      IMFMediaType, IMFMediaBuffer, IMFSample
 *   4. Software DXGI / D3D11 (dxgi.dll, d3d11.dll): factory/adapter1, WARP device,
 *      format/MSAA support, buffers, Texture2D Map/CopyResource, state objects,
 *      shaders/input layout, event/occlusion queries
 *
 * Compiles cleanly with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and MinGW GCC
 * (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror) importing ONLY
 * KERNEL32.dll + CRT (all other DLLs loaded dynamically via LoadLibraryA/GetProcAddress).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a) (sizeof(a) / sizeof((a)[0]))
#define COM_VT(obj) (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Harness: SEH/VEH guard, TSV emission, privilege drop, dynamic loader
 * ========================================================================= */
static char g_ebuf[256];

static const char *E(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ebuf, sizeof(g_ebuf), fmt, ap);
    va_end(ap);
    return g_ebuf;
}

static void emit_hr(const char *k, HRESULT hr, const char *extra)
{
    printf("%s\t0x%08lx\t-\t%s\n", k, (unsigned long)(uint32_t)hr, extra ? extra : "-");
}

static void emit_i64(const char *k, long long v, const char *extra)
{
    printf("%s\t%lld\t-\t%s\n", k, v, extra ? extra : "-");
}

static void emit_u32(const char *k, uint32_t v, const char *extra)
{
    printf("%s\t0x%08lx\t-\t%s\n", k, (unsigned long)v, extra ? extra : "-");
}

static void emit_void(const char *k, const char *extra)
{
    printf("%s\tvoid\t-\t%s\n", k, extra ? extra : "-");
}

static void emit_exc(const char *k, DWORD code)
{
    printf("%s\tEXC:0x%08lx\t-\t-\n", k, (unsigned long)code);
}

static void emit_skip(const char *k, const char *reason)
{
    printf("%s\tSKIP\t-\t%s\n", k, reason ? reason : "unavailable");
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf        g_veh_jmp;

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    /* Catch only genuine NTSTATUS hardware/SEH faults (0xC0xxxxxx), never C++ throws
     * (MSVC 0xE06D7363, MinGW GCC 0x20474343/44), debug strings, or stack overflow. */
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define PROBE_TRY(k_, body_) do { \
    const char *_pk = (k_); \
    if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; body_ g_veh_armed = 0; } \
    else { emit_exc(_pk, g_veh_code); } \
} while (0)
#else
#define PROBE_TRY(k_, body_) do { \
    const char *_pk = (k_); \
    __try { body_ } \
    __except (EXCEPTION_EXECUTE_HANDLER) { emit_exc(_pk, GetExceptionCode()); } \
} while (0)
#endif

#define CALL_HR(k_, expr_, extra_) PROBE_TRY((k_), { HRESULT _hr = (expr_); emit_hr(_pk, _hr, (extra_)); })
#define CALL_I64(k_, expr_, extra_) PROBE_TRY((k_), { long long _v = (long long)(expr_); emit_i64(_pk, _v, (extra_)); })
#define CALL_U32(k_, expr_, extra_) PROBE_TRY((k_), { uint32_t _v = (uint32_t)(expr_); emit_u32(_pk, _v, (extra_)); })

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa("msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa("ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa("msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

static float bits_f32(uint32_t u)
{
    union { uint32_t u; float f; } v;
    v.u = u;
    return v.f;
}

static double bits_f64(uint64_t u)
{
    union { uint64_t u; double d; } v;
    v.u = u;
    return v.d;
}

static int tri_bool(BOOL b)
{
    return b == -1 ? -1 : (b ? 1 : 0);
}

static int guid_eq(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof(GUID)) == 0 ? 1 : 0;
}

typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *fn_AddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *fn_Release)(void *);
typedef void    (WINAPI *fn_CoTaskMemFree)(void *);

static fn_CoTaskMemFree g_pCoTaskMemFree = NULL;

static void safe_release(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
#ifdef _MSC_VER
        __try { COM_FN(fn_Release, p, 2)(p); } __except (EXCEPTION_EXECUTE_HANDLER) {}
#else
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            COM_FN(fn_Release, p, 2)(p);
            g_veh_armed = 0;
        }
#endif
    }
}

/* Disable dangerous privileges on elevated CI runners so probes cannot mutate state. */
static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Common GUIDs & ABI Structs (verified against Windows SDK x64 & x86)
 * ========================================================================= */
static const GUID SW_GUID_NULL    = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID SW_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_GUID_BOGUS   = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };

/* DirectWrite GUIDs */
static const GUID SW_IID_IDWriteFactory       = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID SW_IID_IDWriteTextFormat    = { 0x9c906818, 0x31d7, 0x4fd3, { 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a } };

/* WIC GUIDs */
static const GUID SW_CLSID_WICImagingFactory  = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID SW_IID_IWICImagingFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID SW_WIC_FMT_32BGRA           = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID SW_WIC_FMT_32RGBA           = { 0xf5c7ad2d, 0x6a8d, 0x43dd, { 0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9 } };
static const GUID SW_WIC_FMT_24RGB            = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0d } };
static const GUID SW_WIC_FMT_24BGR            = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID SW_WIC_FMT_8GRAY            = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x08 } };
static const GUID SW_WIC_FMT_DONTCARE         = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x00 } };
static const GUID SW_WIC_CONTAINER_PNG        = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID SW_WIC_CONTAINER_BMP        = { 0x0af1d87e, 0xfcfe, 0x4188, { 0xbd, 0xeb, 0xa7, 0x90, 0x64, 0x71, 0xcb, 0xe3 } };

/* Media Foundation GUIDs */
static const GUID SW_IID_IMFAttributes        = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID SW_IID_IMFMediaType         = { 0x44ae0fa8, 0xea31, 0x4109, { 0x8d, 0x2e, 0x4c, 0xae, 0x49, 0x97, 0xc5, 0x55 } };
static const GUID SW_MF_MT_MAJOR_TYPE         = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID SW_MF_MT_SUBTYPE            = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID SW_MFMediaType_Video        = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFMediaType_Audio        = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFAudioFormat_PCM        = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFAudioFormat_AAC        = { 0x00001610, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFVideoFormat_NV12       = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFVideoFormat_H264       = { 0x34363248, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

/* DXGI / D3D11 GUIDs */
static const GUID SW_IID_IDXGIFactory         = { 0x7b7166ec, 0x21c7, 0x44ae, { 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69 } };
static const GUID SW_IID_IDXGIFactory1        = { 0x770aae78, 0xf26f, 0x4dba, { 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87 } };

/* ABI Structs */
typedef struct {
    FLOAT  left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight;
    UINT32 maxBidiReorderingDepth, lineCount;
} SW_DWRITE_TEXT_METRICS;

typedef struct {
    UINT32 textPosition, length;
    FLOAT  left, top, width, height;
    UINT32 bidiLevel;
    BOOL   isText, isTrimmed;
} SW_DWRITE_HIT_TEST_METRICS;

typedef struct {
    UINT32 granularity, delimiter, delimiterCount;
} SW_DWRITE_TRIMMING;

typedef struct {
    UINT32 nameTag, parameter;
} SW_DWRITE_FONT_FEATURE;

typedef struct {
    UINT32 length, trailingWhitespaceLength, newlineLength;
    FLOAT  height, baseline;
    BOOL   isTrimmed;
} SW_DWRITE_LINE_METRICS;

typedef struct {
    INT X, Y, Width, Height;
} SW_WICRect;

typedef struct {
    WORD vt, r1, r2, r3;
    union {
        UINT32   ulVal;
        UINT64   uhVal;
        double   dblVal;
        void    *ptrVal;
        struct { ULONG cb; void *p; } blob;
    } u;
} SW_PROPVARIANT;

typedef struct {
    WCHAR  Description[128];
    UINT   VendorId, DeviceId, SubSysId, Revision;
    SIZE_T DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    LUID   AdapterLuid;
} SW_DXGI_ADAPTER_DESC;

typedef struct {
    WCHAR  Description[128];
    UINT   VendorId, DeviceId, SubSysId, Revision;
    SIZE_T DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    LUID   AdapterLuid;
    UINT   Flags;
} SW_DXGI_ADAPTER_DESC1;

typedef struct {
    UINT Count, Quality;
} SW_DXGI_SAMPLE_DESC;

typedef struct {
    UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags, StructureByteStride;
} SW_D3D11_BUFFER_DESC;

typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    SW_DXGI_SAMPLE_DESC SampleDesc;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} SW_D3D11_TEXTURE2D_DESC;

typedef struct {
    void *pData;
    UINT  RowPitch, DepthPitch;
} SW_D3D11_MAPPED_SUBRESOURCE;

typedef struct {
    const void *pSysMem;
    UINT        SysMemPitch, SysMemSlicePitch;
} SW_D3D11_SUBRESOURCE_DATA;

typedef struct {
    UINT  Filter, AddressU, AddressV, AddressW;
    FLOAT MipLODBias;
    UINT  MaxAnisotropy, ComparisonFunc;
    FLOAT BorderColor[4];
    FLOAT MinLOD, MaxLOD;
} SW_D3D11_SAMPLER_DESC;

typedef struct {
    BOOL  BlendEnable;
    UINT  SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha;
    UINT8 RenderTargetWriteMask;
} SW_D3D11_RT_BLEND_DESC;

typedef struct {
    BOOL AlphaToCoverageEnable, IndependentBlendEnable;
    SW_D3D11_RT_BLEND_DESC RenderTarget[8];
} SW_D3D11_BLEND_DESC;

typedef struct {
    UINT StencilFailOp, StencilDepthFailOp, StencilPassOp, StencilFunc;
} SW_D3D11_DSOP_DESC;

typedef struct {
    BOOL  DepthEnable;
    UINT  DepthWriteMask, DepthFunc;
    BOOL  StencilEnable;
    UINT8 StencilReadMask, StencilWriteMask;
    SW_D3D11_DSOP_DESC FrontFace, BackFace;
} SW_D3D11_DEPTH_STENCIL_DESC;

typedef struct {
    UINT  FillMode, CullMode;
    BOOL  FrontCounterClockwise;
    INT   DepthBias;
    FLOAT DepthBiasClamp, SlopeScaledDepthBias;
    BOOL  DepthClipEnable, ScissorEnable, MultisampleEnable, AntialiasedLineEnable;
} SW_D3D11_RASTERIZER_DESC;

typedef struct {
    LPCSTR SemanticName;
    UINT   SemanticIndex, Format, InputSlot, AlignedByteOffset, InputSlotClass, InstanceDataStepRate;
} SW_D3D11_INPUT_ELEMENT_DESC;

typedef struct {
    UINT Query, MiscFlags;
} SW_D3D11_QUERY_DESC;

_Static_assert(sizeof(SW_DWRITE_TEXT_METRICS)     == 36u, "DWRITE_TEXT_METRICS size");
_Static_assert(sizeof(SW_DWRITE_HIT_TEST_METRICS) == 36u, "DWRITE_HIT_TEST_METRICS size");
_Static_assert(sizeof(SW_DWRITE_TRIMMING)         == 12u, "DWRITE_TRIMMING size");
_Static_assert(sizeof(SW_DWRITE_FONT_FEATURE)     ==  8u, "DWRITE_FONT_FEATURE size");
_Static_assert(sizeof(SW_DWRITE_LINE_METRICS)     == 24u, "DWRITE_LINE_METRICS size");
_Static_assert(sizeof(SW_WICRect)                 == 16u, "WICRect size");
_Static_assert(sizeof(SW_PROPVARIANT)             == (sizeof(void *) == 8 ? 24u : 16u), "PROPVARIANT size");
_Static_assert(sizeof(SW_DXGI_ADAPTER_DESC)       == (sizeof(void *) == 8 ? 304u : 292u), "DXGI_ADAPTER_DESC size");
_Static_assert(sizeof(SW_DXGI_ADAPTER_DESC1)      == (sizeof(void *) == 8 ? 312u : 296u), "DXGI_ADAPTER_DESC1 size");
_Static_assert(sizeof(SW_D3D11_BUFFER_DESC)       == 24u, "D3D11_BUFFER_DESC size");
_Static_assert(sizeof(SW_D3D11_TEXTURE2D_DESC)    == 44u, "D3D11_TEXTURE2D_DESC size");
_Static_assert(sizeof(SW_D3D11_MAPPED_SUBRESOURCE)== (sizeof(void *) == 8 ? 16u : 12u), "D3D11_MAPPED_SUBRESOURCE size");
_Static_assert(sizeof(SW_D3D11_SUBRESOURCE_DATA)  == (sizeof(void *) == 8 ? 16u : 12u), "D3D11_SUBRESOURCE_DATA size");
_Static_assert(sizeof(SW_D3D11_SAMPLER_DESC)      == 52u, "D3D11_SAMPLER_DESC size");
_Static_assert(sizeof(SW_D3D11_BLEND_DESC)        == 264u, "D3D11_BLEND_DESC size");
_Static_assert(sizeof(SW_D3D11_DEPTH_STENCIL_DESC)== 52u, "D3D11_DEPTH_STENCIL_DESC size");
_Static_assert(sizeof(SW_D3D11_RASTERIZER_DESC)   == 40u, "D3D11_RASTERIZER_DESC size");
_Static_assert(sizeof(SW_D3D11_INPUT_ELEMENT_DESC)== (sizeof(void *) == 8 ? 32u : 28u), "D3D11_INPUT_ELEMENT_DESC size");
_Static_assert(sizeof(SW_D3D11_QUERY_DESC)        ==  8u, "D3D11_QUERY_DESC size");

/* =========================================================================
 * Section 1: DirectWrite (dwrite.dll)
 * ========================================================================= */
static void probe_dwrite(void)
{
    typedef HRESULT (WINAPI *fn_DWCreateFactory)(int, const GUID *, void **);
    /* IDWriteFactory vtable slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_DWGetSysFC)(void *, void **, BOOL);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DWCreateFFRef)(void *, const WCHAR *, const FILETIME *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DWCreateTF)(void *, const WCHAR *, void *, UINT32, UINT32, UINT32, FLOAT, const WCHAR *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DWCreateTypo)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DWCreateTL)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);
    /* IDWriteFontCollection slots */
    typedef UINT32  (STDMETHODCALLTYPE *fn_FCGetCount)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FCGetFamily)(void *, UINT32, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FCFindFamily)(void *, const WCHAR *, UINT32 *, BOOL *);
    /* IDWriteTextFormat slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFSetU32)(void *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFSetF32)(void *, FLOAT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFSetTrim)(void *, const SW_DWRITE_TRIMMING *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFSetLineSp)(void *, UINT32, FLOAT, FLOAT);
    typedef UINT32  (STDMETHODCALLTYPE *fn_TFGetU32)(void *);
    typedef FLOAT   (STDMETHODCALLTYPE *fn_TFGetF32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFGetTrim)(void *, SW_DWRITE_TRIMMING *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFGetLineSp)(void *, UINT32 *, FLOAT *, FLOAT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TFGetStr)(void *, WCHAR *, UINT32);
    /* IDWriteTextLayout slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_TLGetLineMet)(void *, SW_DWRITE_LINE_METRICS *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TLGetMet)(void *, SW_DWRITE_TEXT_METRICS *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TLHitPt)(void *, FLOAT, FLOAT, BOOL *, BOOL *, SW_DWRITE_HIT_TEST_METRICS *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TLHitPos)(void *, UINT32, BOOL, FLOAT *, FLOAT *, SW_DWRITE_HIT_TEST_METRICS *);
    /* IDWriteTypography slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_TypoAdd)(void *, SW_DWRITE_FONT_FEATURE);
    typedef UINT32  (STDMETHODCALLTYPE *fn_TypoCount)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_TypoGet)(void *, UINT32, SW_DWRITE_FONT_FEATURE *);

    fn_DWCreateFactory pCreate = (fn_DWCreateFactory)gpa("dwrite.dll", "DWriteCreateFactory");
    const float f_nan  = bits_f32(0x7fc00000u);
    const float f_pinf = bits_f32(0x7f800000u);
    const float f_ninf = bits_f32(0xff800000u);

    void *fac = NULL, *tmp = NULL;

    /* 1a. DWriteCreateFactory */
    static const struct { const char *k; int type; const GUID *iid; int null_out; } fcases[] = {
        { "dwrite.factory.shared",       0, &SW_IID_IDWriteFactory,    0 },
        { "dwrite.factory.isolated",     1, &SW_IID_IDWriteFactory,    0 },
        { "dwrite.factory.type_neg1",   -1, &SW_IID_IDWriteFactory,    0 },
        { "dwrite.factory.type_2",       2, &SW_IID_IDWriteFactory,    0 },
        { "dwrite.factory.type_99",     99, &SW_IID_IDWriteFactory,    0 },
        { "dwrite.factory.iid_iunk",     0, &SW_IID_IUnknown,          0 },
        { "dwrite.factory.iid_null",     0, &SW_GUID_NULL,             0 },
        { "dwrite.factory.iid_bogus",    0, &SW_IID_IDWriteTextFormat, 0 },
        { "dwrite.factory.null_out",     0, &SW_IID_IDWriteFactory,    1 },
        { "dwrite.factory.badtype_null", 9, &SW_IID_IDWriteFactory,    1 },
    };
    for (size_t i = 0; i < CNT(fcases); i++) {
        if (!pCreate) { emit_skip(fcases[i].k, "no_dwrite"); continue; }
        tmp = (void *)(uintptr_t)0x1;
        CALL_HR(fcases[i].k, pCreate(fcases[i].type, fcases[i].iid, fcases[i].null_out ? NULL : &tmp),
                E("nn=%d", (!fcases[i].null_out && tmp != NULL && tmp != (void *)(uintptr_t)0x1) ? 1 : 0));
        if (!fcases[i].null_out && tmp && tmp != (void *)(uintptr_t)0x1) {
            if (i == 0 && !fac) fac = tmp;
            else safe_release(&tmp);
        }
    }

    if (fac) {
        tmp = NULL;
        CALL_HR("dwrite.factory.qi_iunk",  COM_FN(fn_QI, fac, 0)(fac, &SW_IID_IUnknown, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.factory.qi_self",  COM_FN(fn_QI, fac, 0)(fac, &SW_IID_IDWriteFactory, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.factory.qi_bogus", COM_FN(fn_QI, fac, 0)(fac, &SW_GUID_BOGUS, &tmp), E("nn=%d", tmp != NULL));
        CALL_HR("dwrite.factory.qi_null",  COM_FN(fn_QI, fac, 0)(fac, &SW_IID_IUnknown, NULL), "-");
    } else {
        emit_skip("dwrite.factory.qi_iunk", "no_fac");
        emit_skip("dwrite.factory.qi_self", "no_fac");
        emit_skip("dwrite.factory.qi_bogus", "no_fac");
        emit_skip("dwrite.factory.qi_null", "no_fac");
    }

    /* 1b. GetSystemFontCollection */
    void *fc = NULL;
    if (fac) {
        CALL_HR("dwrite.fontcol.sys_false", COM_FN(fn_DWGetSysFC, fac, 3)(fac, &fc, FALSE), E("nn=%d", fc != NULL));
        tmp = NULL;
        CALL_HR("dwrite.fontcol.sys_true",  COM_FN(fn_DWGetSysFC, fac, 3)(fac, &tmp, TRUE), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.fontcol.sys_null",  COM_FN(fn_DWGetSysFC, fac, 3)(fac, NULL, FALSE), "-");
    } else {
        emit_skip("dwrite.fontcol.sys_false", "no_fac");
        emit_skip("dwrite.fontcol.sys_true", "no_fac");
        emit_skip("dwrite.fontcol.sys_null", "no_fac");
    }

    if (fc) {
        CALL_I64("dwrite.fontcol.count_gt0", COM_FN(fn_FCGetCount, fc, 3)(fc) > 0u ? 1 : 0, "-");
        tmp = NULL;
        CALL_HR("dwrite.fontcol.get0",    COM_FN(fn_FCGetFamily, fc, 4)(fc, 0, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.fontcol.get_oob", COM_FN(fn_FCGetFamily, fc, 4)(fc, 999999u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.fontcol.get_null", COM_FN(fn_FCGetFamily, fc, 4)(fc, 0, NULL), "-");

        UINT32 idx = 0x5555u; BOOL ex = -1;
        CALL_HR("dwrite.fontcol.find_missing", COM_FN(fn_FCFindFamily, fc, 5)(fc, L"__NoSuchFont_Sweep12__", &idx, &ex),
                E("ex=%d;idx_max=%d", tri_bool(ex), idx == 0xFFFFFFFFu ? 1 : 0));
        idx = 0x5555u; ex = -1;
        CALL_HR("dwrite.fontcol.find_empty", COM_FN(fn_FCFindFamily, fc, 5)(fc, L"", &idx, &ex), E("ex=%d", tri_bool(ex)));
        CALL_HR("dwrite.fontcol.find_null_name", COM_FN(fn_FCFindFamily, fc, 5)(fc, NULL, &idx, &ex), "-");
        CALL_HR("dwrite.fontcol.find_null_idx",  COM_FN(fn_FCFindFamily, fc, 5)(fc, L"Arial", NULL, &ex), "-");
        CALL_HR("dwrite.fontcol.find_null_ex",   COM_FN(fn_FCFindFamily, fc, 5)(fc, L"Arial", &idx, NULL), "-");
    } else {
        static const char *const sk[] = {
            "dwrite.fontcol.count_gt0", "dwrite.fontcol.get0", "dwrite.fontcol.get_oob",
            "dwrite.fontcol.get_null", "dwrite.fontcol.find_missing", "dwrite.fontcol.find_empty",
            "dwrite.fontcol.find_null_name", "dwrite.fontcol.find_null_idx", "dwrite.fontcol.find_null_ex"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_fc");
    }

    /* 1c. CreateTextFormat matrix */
    void *tf = NULL;
    {
        const struct {
            const char *k; const WCHAR *fam; UINT32 w, st, str; float sz; const WCHAR *loc; int null_out;
        } tf_cases[] = {
            { "dwrite.tf.valid_arial",   L"Arial",          400, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.valid_segoe",   L"Segoe UI",       700, 2, 5, 12.0f,  L"en-US", 0 },
            { "dwrite.tf.unknown_fam",   L"NoSuchFam_Sw12", 400, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.empty_fam",     L"",               400, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.null_fam",      NULL,              400, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.sz_zero",       L"Arial",          400, 0, 5,  0.0f,  L"en-US", 0 },
            { "dwrite.tf.sz_neg1",       L"Arial",          400, 0, 5, -1.0f,  L"en-US", 0 },
            { "dwrite.tf.sz_tiny",       L"Arial",          400, 0, 5, 0.001f, L"en-US", 0 },
            { "dwrite.tf.sz_huge",       L"Arial",          400, 0, 5, 1e5f,   L"en-US", 0 },
            { "dwrite.tf.sz_nan",        L"Arial",          400, 0, 5, f_nan,  L"en-US", 0 },
            { "dwrite.tf.sz_pinf",       L"Arial",          400, 0, 5, f_pinf, L"en-US", 0 },
            { "dwrite.tf.sz_ninf",       L"Arial",          400, 0, 5, f_ninf, L"en-US", 0 },
            { "dwrite.tf.wt_0",          L"Arial",            0, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.wt_1",          L"Arial",            1, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.wt_999",        L"Arial",          999, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.wt_1000",       L"Arial",         1000, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.wt_neg1",       L"Arial",  0xFFFFFFFFu, 0, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.st_oblique",    L"Arial",          400, 1, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.st_italic",     L"Arial",          400, 2, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.st_3",          L"Arial",          400, 3, 5, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.st_neg1",       L"Arial",          400, 0xFFFFFFFFu, 5, 16.0f, L"en-US", 0 },
            { "dwrite.tf.str_0",         L"Arial",          400, 0, 0, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.str_1",         L"Arial",          400, 0, 1, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.str_9",         L"Arial",          400, 0, 9, 16.0f,  L"en-US", 0 },
            { "dwrite.tf.str_10",        L"Arial",          400, 0, 10, 16.0f, L"en-US", 0 },
            { "dwrite.tf.str_neg1",      L"Arial",          400, 0, 0xFFFFFFFFu, 16.0f, L"en-US", 0 },
            { "dwrite.tf.loc_empty",     L"Arial",          400, 0, 5, 16.0f,  L"",      0 },
            { "dwrite.tf.loc_null",      L"Arial",          400, 0, 5, 16.0f,  NULL,     0 },
            { "dwrite.tf.null_out",      L"Arial",          400, 0, 5, 16.0f,  L"en-US", 1 },
        };
        for (size_t i = 0; i < CNT(tf_cases); i++) {
            if (!fac) { emit_skip(tf_cases[i].k, "no_fac"); continue; }
            tmp = NULL;
            CALL_HR(tf_cases[i].k,
                    COM_FN(fn_DWCreateTF, fac, 15)(fac, tf_cases[i].fam, NULL,
                        tf_cases[i].w, tf_cases[i].st, tf_cases[i].str,
                        tf_cases[i].sz, tf_cases[i].loc, tf_cases[i].null_out ? NULL : &tmp),
                    E("nn=%d", (!tf_cases[i].null_out && tmp != NULL) ? 1 : 0));
            if (i == 0 && tmp && !tf) tf = tmp;
            else safe_release(&tmp);
        }
    }

    /* 1d. IDWriteTextFormat getters & setters */
    if (tf) {
        CALL_I64("dwrite.tf.get.align_def",   COM_FN(fn_TFGetU32, tf, 11)(tf), "-");
        CALL_I64("dwrite.tf.get.palign_def",  COM_FN(fn_TFGetU32, tf, 12)(tf), "-");
        CALL_I64("dwrite.tf.get.wrap_def",    COM_FN(fn_TFGetU32, tf, 13)(tf), "-");
        CALL_I64("dwrite.tf.get.rdir_def",    COM_FN(fn_TFGetU32, tf, 14)(tf), "-");
        CALL_I64("dwrite.tf.get.fdir_def",    COM_FN(fn_TFGetU32, tf, 15)(tf), "-");
        CALL_I64("dwrite.tf.get.weight",      COM_FN(fn_TFGetU32, tf, 22)(tf), "-");
        CALL_I64("dwrite.tf.get.style",       COM_FN(fn_TFGetU32, tf, 23)(tf), "-");
        CALL_I64("dwrite.tf.get.stretch",     COM_FN(fn_TFGetU32, tf, 24)(tf), "-");
        CALL_I64("dwrite.tf.get.size",        (long long)COM_FN(fn_TFGetF32, tf, 25)(tf), "-");
        CALL_I64("dwrite.tf.get.famlen",      COM_FN(fn_TFGetU32, tf, 20)(tf), "-");
        CALL_I64("dwrite.tf.get.loclen",      COM_FN(fn_TFGetU32, tf, 26)(tf), "-");

        WCHAR wbuf[32];
        memset(wbuf, 0, sizeof(wbuf));
        CALL_HR("dwrite.tf.get.fam_ok",    COM_FN(fn_TFGetStr, tf, 21)(tf, wbuf, 32), E("match=%d", wcscmp(wbuf, L"Arial") == 0));
        CALL_HR("dwrite.tf.get.fam_small", COM_FN(fn_TFGetStr, tf, 21)(tf, wbuf, 3), "-");
        CALL_HR("dwrite.tf.get.fam_zero",  COM_FN(fn_TFGetStr, tf, 21)(tf, wbuf, 0), "-");
        /* Note: GetFontFamilyName(NULL, 32) calls abort() (rc=3) inside Win11 dwrite.dll; omitted for CI safety. */
        memset(wbuf, 0, sizeof(wbuf));
        CALL_HR("dwrite.tf.get.loc_ok",    COM_FN(fn_TFGetStr, tf, 27)(tf, wbuf, 32), E("match=%d", wcscmp(wbuf, L"en-US") == 0));
        CALL_HR("dwrite.tf.get.loc_small", COM_FN(fn_TFGetStr, tf, 27)(tf, wbuf, 2), "-");

        static const struct { const char *k; UINT32 v; } ta[] = {
            { "dwrite.tf.align.0", 0 }, { "dwrite.tf.align.1", 1 }, { "dwrite.tf.align.2", 2 },
            { "dwrite.tf.align.3", 3 }, { "dwrite.tf.align.4_bad", 4 }, { "dwrite.tf.align.neg1_bad", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(ta); i++)
            CALL_HR(ta[i].k, COM_FN(fn_TFSetU32, tf, 3)(tf, ta[i].v), E("get=%u", COM_FN(fn_TFGetU32, tf, 11)(tf)));
        COM_FN(fn_TFSetU32, tf, 3)(tf, 0);

        static const struct { const char *k; UINT32 v; } pa[] = {
            { "dwrite.tf.palign.0", 0 }, { "dwrite.tf.palign.1", 1 }, { "dwrite.tf.palign.2", 2 },
            { "dwrite.tf.palign.3_bad", 3 }, { "dwrite.tf.palign.neg1_bad", 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < CNT(pa); i++)
            CALL_HR(pa[i].k, COM_FN(fn_TFSetU32, tf, 4)(tf, pa[i].v), E("get=%u", COM_FN(fn_TFGetU32, tf, 12)(tf)));
        COM_FN(fn_TFSetU32, tf, 4)(tf, 0);

        static const struct { const char *k; UINT32 v; } ww[] = {
            { "dwrite.tf.wrap.0", 0 }, { "dwrite.tf.wrap.1", 1 }, { "dwrite.tf.wrap.2", 2 },
            { "dwrite.tf.wrap.3", 3 }, { "dwrite.tf.wrap.4", 4 }, { "dwrite.tf.wrap.5_bad", 5 }
        };
        for (size_t i = 0; i < CNT(ww); i++)
            CALL_HR(ww[i].k, COM_FN(fn_TFSetU32, tf, 5)(tf, ww[i].v), E("get=%u", COM_FN(fn_TFGetU32, tf, 13)(tf)));
        COM_FN(fn_TFSetU32, tf, 5)(tf, 0);

        static const struct { const char *k; UINT32 v; } rd[] = {
            { "dwrite.tf.rdir.0", 0 }, { "dwrite.tf.rdir.1", 1 }, { "dwrite.tf.rdir.2", 2 },
            { "dwrite.tf.rdir.3", 3 }, { "dwrite.tf.rdir.4_bad", 4 }
        };
        for (size_t i = 0; i < CNT(rd); i++)
            CALL_HR(rd[i].k, COM_FN(fn_TFSetU32, tf, 6)(tf, rd[i].v), E("get=%u", COM_FN(fn_TFGetU32, tf, 14)(tf)));
        COM_FN(fn_TFSetU32, tf, 6)(tf, 0);

        static const struct { const char *k; UINT32 v; } fd[] = {
            { "dwrite.tf.fdir.0", 0 }, { "dwrite.tf.fdir.1", 1 }, { "dwrite.tf.fdir.2", 2 },
            { "dwrite.tf.fdir.3", 3 }, { "dwrite.tf.fdir.4_bad", 4 }
        };
        for (size_t i = 0; i < CNT(fd); i++)
            CALL_HR(fd[i].k, COM_FN(fn_TFSetU32, tf, 7)(tf, fd[i].v), E("get=%u", COM_FN(fn_TFGetU32, tf, 15)(tf)));
        COM_FN(fn_TFSetU32, tf, 7)(tf, 0);

        CALL_HR("dwrite.tf.tab.16",   COM_FN(fn_TFSetF32, tf, 8)(tf, 16.0f), E("get=%d", (int)COM_FN(fn_TFGetF32, tf, 16)(tf)));
        CALL_HR("dwrite.tf.tab.0",    COM_FN(fn_TFSetF32, tf, 8)(tf, 0.0f),  "-");
        CALL_HR("dwrite.tf.tab.neg1", COM_FN(fn_TFSetF32, tf, 8)(tf, -1.0f), "-");
        CALL_HR("dwrite.tf.tab.nan",  COM_FN(fn_TFSetF32, tf, 8)(tf, f_nan), "-");

        SW_DWRITE_TRIMMING tr = { 1, 0, 0 }, tr_out = { 99, 99, 99 };
        void *tsign = NULL;
        CALL_HR("dwrite.tf.trim.char",  COM_FN(fn_TFSetTrim, tf, 9)(tf, &tr, NULL), "-");
        CALL_HR("dwrite.tf.trim.get",   COM_FN(fn_TFGetTrim, tf, 17)(tf, &tr_out, &tsign), E("g=%u", tr_out.granularity));
        safe_release(&tsign);
        tr.granularity = 99;
        CALL_HR("dwrite.tf.trim.bad",   COM_FN(fn_TFSetTrim, tf, 9)(tf, &tr, NULL), "-");
        CALL_HR("dwrite.tf.trim.null",  COM_FN(fn_TFSetTrim, tf, 9)(tf, NULL, NULL), "-");

        UINT32 lsm = 99; float lsp = -1.0f, lbl = -1.0f;
        CALL_HR("dwrite.tf.ls.default_ok",  COM_FN(fn_TFSetLineSp, tf, 10)(tf, 0, 0.0f, 0.0f), "-");
        CALL_HR("dwrite.tf.ls.uniform_ok",  COM_FN(fn_TFSetLineSp, tf, 10)(tf, 1, 20.0f, 16.0f), "-");
        CALL_HR("dwrite.tf.ls.get",         COM_FN(fn_TFGetLineSp, tf, 18)(tf, &lsm, &lsp, &lbl),
                E("m=%u;sp=%d;bl=%d", lsm, (int)lsp, (int)lbl));
        CALL_HR("dwrite.tf.ls.uniform_neg", COM_FN(fn_TFSetLineSp, tf, 10)(tf, 1, -1.0f, 10.0f), "-");
        CALL_HR("dwrite.tf.ls.uniform_nan", COM_FN(fn_TFSetLineSp, tf, 10)(tf, 1, f_nan, 10.0f), "-");
        CALL_HR("dwrite.tf.ls.prop_ok",     COM_FN(fn_TFSetLineSp, tf, 10)(tf, 2, 1.2f, 0.8f), "-");
        CALL_HR("dwrite.tf.ls.bad_method",  COM_FN(fn_TFSetLineSp, tf, 10)(tf, 3, 20.0f, 16.0f), "-");
        CALL_HR("dwrite.tf.ls.get_null",    COM_FN(fn_TFGetLineSp, tf, 18)(tf, NULL, &lsp, &lbl), "-");
        COM_FN(fn_TFSetLineSp, tf, 10)(tf, 0, 0.0f, 0.0f);
    } else {
        static const char *const sk[] = {
            "dwrite.tf.get.align_def", "dwrite.tf.get.palign_def", "dwrite.tf.get.wrap_def",
            "dwrite.tf.get.rdir_def", "dwrite.tf.get.fdir_def", "dwrite.tf.get.weight",
            "dwrite.tf.get.style", "dwrite.tf.get.stretch", "dwrite.tf.get.size",
            "dwrite.tf.get.famlen", "dwrite.tf.get.loclen", "dwrite.tf.get.fam_ok",
            "dwrite.tf.get.fam_small", "dwrite.tf.get.fam_zero", "dwrite.tf.get.fam_null",
            "dwrite.tf.get.loc_ok", "dwrite.tf.get.loc_small",
            "dwrite.tf.align.0", "dwrite.tf.align.1", "dwrite.tf.align.2",
            "dwrite.tf.align.3", "dwrite.tf.align.4_bad", "dwrite.tf.align.neg1_bad",
            "dwrite.tf.palign.0", "dwrite.tf.palign.1", "dwrite.tf.palign.2",
            "dwrite.tf.palign.3_bad", "dwrite.tf.palign.neg1_bad",
            "dwrite.tf.wrap.0", "dwrite.tf.wrap.1", "dwrite.tf.wrap.2",
            "dwrite.tf.wrap.3", "dwrite.tf.wrap.4", "dwrite.tf.wrap.5_bad",
            "dwrite.tf.rdir.0", "dwrite.tf.rdir.1", "dwrite.tf.rdir.2",
            "dwrite.tf.rdir.3", "dwrite.tf.rdir.4_bad",
            "dwrite.tf.fdir.0", "dwrite.tf.fdir.1", "dwrite.tf.fdir.2",
            "dwrite.tf.fdir.3", "dwrite.tf.fdir.4_bad",
            "dwrite.tf.tab.16", "dwrite.tf.tab.0", "dwrite.tf.tab.neg1", "dwrite.tf.tab.nan",
            "dwrite.tf.trim.char", "dwrite.tf.trim.get", "dwrite.tf.trim.bad", "dwrite.tf.trim.null",
            "dwrite.tf.ls.default_ok", "dwrite.tf.ls.uniform_ok", "dwrite.tf.ls.get",
            "dwrite.tf.ls.uniform_neg", "dwrite.tf.ls.uniform_nan", "dwrite.tf.ls.prop_ok",
            "dwrite.tf.ls.bad_method", "dwrite.tf.ls.get_null"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_tf");
    }

    /* 1e. CreateTextLayout & IDWriteTextLayout */
    void *tl_ascii = NULL, *tl_empty = NULL, *tl_multi = NULL;
    {
        const struct {
            const char *k; const WCHAR *s; UINT32 len; int use_tf; float mw, mh; int null_out;
        } tl_cases[] = {
            { "dwrite.tl.ascii_100",    L"Hello World", 11, 1, 100.0f, 100.0f, 0 },
            { "dwrite.tl.empty",        L"",             0, 1, 100.0f, 100.0f, 0 },
            { "dwrite.tl.multiline",    L"A\nB\nC",      5, 1, 100.0f, 100.0f, 0 },
            { "dwrite.tl.mw_zero",      L"Hello",        5, 1,   0.0f, 100.0f, 0 },
            { "dwrite.tl.mw_neg1",      L"Hello",        5, 1,  -1.0f, 100.0f, 0 },
            { "dwrite.tl.mw_nan",       L"Hello",        5, 1,  f_nan, 100.0f, 0 },
            { "dwrite.tl.mh_zero",      L"Hello",        5, 1, 100.0f,   0.0f, 0 },
            { "dwrite.tl.mh_neg1",      L"Hello",        5, 1, 100.0f,  -1.0f, 0 },
            { "dwrite.tl.mh_nan",       L"Hello",        5, 1, 100.0f,  f_nan, 0 },
            { "dwrite.tl.null_str_0",   NULL,            0, 1, 100.0f, 100.0f, 0 },
            { "dwrite.tl.null_str_5",   NULL,            5, 1, 100.0f, 100.0f, 0 },
            { "dwrite.tl.null_tf",      L"Hello",        5, 0, 100.0f, 100.0f, 0 },
            { "dwrite.tl.null_out",     L"Hello",        5, 1, 100.0f, 100.0f, 1 },
        };
        for (size_t i = 0; i < CNT(tl_cases); i++) {
            if (!fac || (tl_cases[i].use_tf && !tf)) { emit_skip(tl_cases[i].k, "no_parent"); continue; }
            tmp = NULL;
            CALL_HR(tl_cases[i].k,
                    COM_FN(fn_DWCreateTL, fac, 18)(fac, tl_cases[i].s, tl_cases[i].len,
                        tl_cases[i].use_tf ? tf : NULL, tl_cases[i].mw, tl_cases[i].mh,
                        tl_cases[i].null_out ? NULL : &tmp),
                    E("nn=%d", (!tl_cases[i].null_out && tmp != NULL) ? 1 : 0));
            if (i == 0 && tmp) tl_ascii = tmp;
            else if (i == 1 && tmp) tl_empty = tmp;
            else if (i == 2 && tmp) tl_multi = tmp;
            else safe_release(&tmp);
        }
    }

    if (tl_ascii) {
        SW_DWRITE_TEXT_METRICS m;
        memset(&m, 0, sizeof(m));
        CALL_HR("dwrite.tl.ascii.metrics", COM_FN(fn_TLGetMet, tl_ascii, 60)(tl_ascii, &m),
                E("w_gt0=%d;h_gt0=%d;lines_ge1=%d;lw=%d;lh=%d",
                  m.width > 0.0f ? 1 : 0, m.height > 0.0f ? 1 : 0,
                  m.lineCount >= 1u ? 1 : 0, (int)m.layoutWidth, (int)m.layoutHeight));
        CALL_HR("dwrite.tl.ascii.metrics_null", COM_FN(fn_TLGetMet, tl_ascii, 60)(tl_ascii, NULL), "-");

        UINT32 lc = 0;
        SW_DWRITE_LINE_METRICS lm[4];
        memset(lm, 0, sizeof(lm));
        CALL_HR("dwrite.tl.ascii.linemet_query", COM_FN(fn_TLGetLineMet, tl_ascii, 59)(tl_ascii, NULL, 0, &lc),
                E("ge1=%d", lc >= 1u ? 1 : 0));
        CALL_HR("dwrite.tl.ascii.linemet_ok",    COM_FN(fn_TLGetLineMet, tl_ascii, 59)(tl_ascii, lm, 4, &lc),
                E("ge1=%d;len_gt0=%d", lc >= 1u ? 1 : 0, lm[0].length > 0u ? 1 : 0));
        CALL_HR("dwrite.tl.ascii.linemet_null",  COM_FN(fn_TLGetLineMet, tl_ascii, 59)(tl_ascii, lm, 4, NULL), "-");

        BOOL trail = 2, ins = 2;
        SW_DWRITE_HIT_TEST_METRICS htm;
        memset(&htm, 0, sizeof(htm));
        CALL_HR("dwrite.tl.hitpt.origin", COM_FN(fn_TLHitPt, tl_ascii, 64)(tl_ascii, 0.0f, 0.0f, &trail, &ins, &htm),
                E("pos=%u;len=%u;istxt=%d;h_gt0=%d", htm.textPosition, htm.length, htm.isText ? 1 : 0, htm.height > 0.0f ? 1 : 0));
        memset(&htm, 0, sizeof(htm));
        CALL_HR("dwrite.tl.hitpt.neg",    COM_FN(fn_TLHitPt, tl_ascii, 64)(tl_ascii, -50.0f, -50.0f, &trail, &ins, &htm),
                E("ins=%d;pos=%u", ins ? 1 : 0, htm.textPosition));
        memset(&htm, 0, sizeof(htm));
        CALL_HR("dwrite.tl.hitpt.far",    COM_FN(fn_TLHitPt, tl_ascii, 64)(tl_ascii, 9999.0f, 9999.0f, &trail, &ins, &htm),
                E("ins=%d;pos_ge1=%d", ins ? 1 : 0, htm.textPosition >= 1u ? 1 : 0));
        CALL_HR("dwrite.tl.hitpt.null_m", COM_FN(fn_TLHitPt, tl_ascii, 64)(tl_ascii, 0.0f, 0.0f, &trail, &ins, NULL), "-");

        FLOAT px = -1.0f, py = -1.0f;
        memset(&htm, 0, sizeof(htm));
        CALL_HR("dwrite.tl.hitpos.0",     COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 0, FALSE, &px, &py, &htm),
                E("pos=%u;len=%u;x_ge0=%d;y_ge0=%d", htm.textPosition, htm.length, px >= 0.0f ? 1 : 0, py >= 0.0f ? 1 : 0));
        CALL_HR("dwrite.tl.hitpos.5",     COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 5, FALSE, &px, &py, &htm),
                E("pos=%u;x_gt0=%d", htm.textPosition, px > 0.0f ? 1 : 0));
        CALL_HR("dwrite.tl.hitpos.5_tr",  COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 5, TRUE,  &px, &py, &htm),
                E("pos=%u;x_gt0=%d", htm.textPosition, px > 0.0f ? 1 : 0));
        CALL_HR("dwrite.tl.hitpos.end",   COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 11, FALSE, &px, &py, &htm),
                E("pos=%u", htm.textPosition));
        CALL_HR("dwrite.tl.hitpos.oob",   COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 100, FALSE, &px, &py, &htm),
                E("pos=%u", htm.textPosition));
        CALL_HR("dwrite.tl.hitpos.null_x",COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 0, FALSE, NULL, &py, &htm), "-");
        CALL_HR("dwrite.tl.hitpos.null_m",COM_FN(fn_TLHitPos, tl_ascii, 65)(tl_ascii, 0, FALSE, &px, &py, NULL), "-");

        CALL_HR("dwrite.tl.set_mw_50",    COM_FN(fn_TFSetF32, tl_ascii, 28)(tl_ascii, 50.0f), E("get=%d", (int)COM_FN(fn_TFGetF32, tl_ascii, 42)(tl_ascii)));
        CALL_HR("dwrite.tl.set_mw_neg1",  COM_FN(fn_TFSetF32, tl_ascii, 28)(tl_ascii, -1.0f), "-");
        CALL_HR("dwrite.tl.set_mh_50",    COM_FN(fn_TFSetF32, tl_ascii, 29)(tl_ascii, 50.0f), E("get=%d", (int)COM_FN(fn_TFGetF32, tl_ascii, 43)(tl_ascii)));
        CALL_HR("dwrite.tl.set_mh_neg1",  COM_FN(fn_TFSetF32, tl_ascii, 29)(tl_ascii, -1.0f), "-");
    } else {
        static const char *const sk[] = {
            "dwrite.tl.ascii.metrics", "dwrite.tl.ascii.metrics_null",
            "dwrite.tl.ascii.linemet_query", "dwrite.tl.ascii.linemet_ok", "dwrite.tl.ascii.linemet_null",
            "dwrite.tl.hitpt.origin", "dwrite.tl.hitpt.neg", "dwrite.tl.hitpt.far", "dwrite.tl.hitpt.null_m",
            "dwrite.tl.hitpos.0", "dwrite.tl.hitpos.5", "dwrite.tl.hitpos.5_tr", "dwrite.tl.hitpos.end",
            "dwrite.tl.hitpos.oob", "dwrite.tl.hitpos.null_x", "dwrite.tl.hitpos.null_m",
            "dwrite.tl.set_mw_50", "dwrite.tl.set_mw_neg1", "dwrite.tl.set_mh_50", "dwrite.tl.set_mh_neg1"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_tl");
    }

    if (tl_empty) {
        SW_DWRITE_TEXT_METRICS m;
        memset(&m, 0, sizeof(m));
        CALL_HR("dwrite.tl.empty.metrics", COM_FN(fn_TLGetMet, tl_empty, 60)(tl_empty, &m),
                E("w_eq0=%d;h_gt0=%d;lines=%u", m.width == 0.0f ? 1 : 0, m.height > 0.0f ? 1 : 0, m.lineCount));
    } else {
        emit_skip("dwrite.tl.empty.metrics", "no_tl_empty");
    }

    if (tl_multi) {
        SW_DWRITE_TEXT_METRICS m;
        memset(&m, 0, sizeof(m));
        CALL_HR("dwrite.tl.multi.metrics", COM_FN(fn_TLGetMet, tl_multi, 60)(tl_multi, &m),
                E("lines_ge3=%d;w_gt0=%d;h_gt0=%d", m.lineCount >= 3u ? 1 : 0, m.width > 0.0f ? 1 : 0, m.height > 0.0f ? 1 : 0));
    } else {
        emit_skip("dwrite.tl.multi.metrics", "no_tl_multi");
    }

    /* 1f. CreateFontFileReference & CreateTypography */
    if (fac) {
        tmp = NULL;
        CALL_HR("dwrite.ffref.null_path", COM_FN(fn_DWCreateFFRef, fac, 7)(fac, NULL, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.ffref.empty",     COM_FN(fn_DWCreateFFRef, fac, 7)(fac, L"", NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.ffref.missing",   COM_FN(fn_DWCreateFFRef, fac, 7)(fac, L"C:\\__NoSuchFontFile_Sweep12__.ttf", NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dwrite.ffref.null_out",  COM_FN(fn_DWCreateFFRef, fac, 7)(fac, L"C:\\__NoSuchFontFile_Sweep12__.ttf", NULL, NULL), "-");

        void *typo = NULL;
        CALL_HR("dwrite.typo.create",     COM_FN(fn_DWCreateTypo, fac, 16)(fac, &typo), E("nn=%d", typo != NULL));
        CALL_HR("dwrite.typo.null_out",   COM_FN(fn_DWCreateTypo, fac, 16)(fac, NULL), "-");
        if (typo) {
            SW_DWRITE_FONT_FEATURE f1 = { 0x6167696cu /* 'liga' */, 1u };
            SW_DWRITE_FONT_FEATURE f2 = { 0x6e72656bu /* 'kern' */, 0u };
            SW_DWRITE_FONT_FEATURE fout = { 0, 0 };
            CALL_I64("dwrite.typo.count0",  COM_FN(fn_TypoCount, typo, 4)(typo), "-");
            CALL_HR("dwrite.typo.get_oob0", COM_FN(fn_TypoGet, typo, 5)(typo, 0, &fout), "-");
            CALL_HR("dwrite.typo.add1",     COM_FN(fn_TypoAdd, typo, 3)(typo, f1), "-");
            CALL_HR("dwrite.typo.add2",     COM_FN(fn_TypoAdd, typo, 3)(typo, f2), "-");
            CALL_I64("dwrite.typo.count2",  COM_FN(fn_TypoCount, typo, 4)(typo), "-");
            CALL_HR("dwrite.typo.get0",     COM_FN(fn_TypoGet, typo, 5)(typo, 0, &fout), E("tag=0x%08x;p=%u", fout.nameTag, fout.parameter));
            CALL_HR("dwrite.typo.get1",     COM_FN(fn_TypoGet, typo, 5)(typo, 1, &fout), E("tag=0x%08x;p=%u", fout.nameTag, fout.parameter));
            CALL_HR("dwrite.typo.get_oob2", COM_FN(fn_TypoGet, typo, 5)(typo, 2, &fout), "-");
            CALL_HR("dwrite.typo.get_null", COM_FN(fn_TypoGet, typo, 5)(typo, 0, NULL), "-");
            safe_release(&typo);
        } else {
            static const char *const sk[] = {
                "dwrite.typo.count0", "dwrite.typo.get_oob0", "dwrite.typo.add1", "dwrite.typo.add2",
                "dwrite.typo.count2", "dwrite.typo.get0", "dwrite.typo.get1", "dwrite.typo.get_oob2", "dwrite.typo.get_null"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_typo");
        }
    } else {
        static const char *const sk[] = {
            "dwrite.ffref.null_path", "dwrite.ffref.empty", "dwrite.ffref.missing", "dwrite.ffref.null_out",
            "dwrite.typo.create", "dwrite.typo.null_out", "dwrite.typo.count0", "dwrite.typo.get_oob0",
            "dwrite.typo.add1", "dwrite.typo.add2", "dwrite.typo.count2", "dwrite.typo.get0",
            "dwrite.typo.get1", "dwrite.typo.get_oob2", "dwrite.typo.get_null"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_fac");
    }

    safe_release(&tl_multi);
    safe_release(&tl_empty);
    safe_release(&tl_ascii);
    safe_release(&tf);
    safe_release(&fc);
    safe_release(&fac);
}

/* =========================================================================
 * Section 2: WIC (windowscodecs.dll)
 * ========================================================================= */
/* Verified 1x1 24bpp BGR BMP (pixel R=0x11, G=0x22, B=0x33) */
static const BYTE g_bmp_1x1[58] = {
    0x42, 0x4d, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00,
    0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x13, 0x0b, 0x00, 0x00,
    0x13, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0x22, 0x11, 0x00
};

/* Verified 1x1 24bpp RGB PNG (pixel R=0x11, G=0x22, B=0x33) */
static const BYTE g_png_1x1[69] = {
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
    0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
    0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78,
    0x9c, 0x63, 0x10, 0x54, 0x32, 0x06, 0x00, 0x00, 0xae, 0x00, 0x67, 0x15, 0x1e, 0xa1,
    0x5f, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};

static void probe_wic(void)
{
    typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *fn_WICProxy)(UINT, void **);
    /* IWICImagingFactory */
    typedef HRESULT (STDMETHODCALLTYPE *fn_WICCreateDecStm)(void *, void *, const GUID *, UINT, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_WICCreateEnc)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_WICCreateObj)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_WICCreateBmp)(void *, UINT, UINT, const GUID *, UINT, void **);
    /* IWICBitmapSource / IWICBitmap */
    typedef HRESULT (STDMETHODCALLTYPE *fn_SrcGetSize)(void *, UINT *, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SrcGetFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SrcGetRes)(void *, double *, double *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SrcCopyPx)(void *, const SW_WICRect *, UINT, UINT, BYTE *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_BmpLock)(void *, const SW_WICRect *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_BmpSetRes)(void *, double, double);
    /* IWICBitmapLock */
    typedef HRESULT (STDMETHODCALLTYPE *fn_LckStride)(void *, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_LckData)(void *, UINT *, BYTE **);
    /* IWICFormatConverter */
    typedef HRESULT (STDMETHODCALLTYPE *fn_FCInit)(void *, void *, const GUID *, UINT, void *, double, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FCCanConv)(void *, const GUID *, const GUID *, BOOL *);
    /* IWICBitmapScaler / Clipper / FlipRotator */
    typedef HRESULT (STDMETHODCALLTYPE *fn_ScaleInit)(void *, void *, UINT, UINT, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ClipInit)(void *, void *, const SW_WICRect *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FlipInit)(void *, void *, UINT);
    /* IWICStream / IStream */
    typedef HRESULT (STDMETHODCALLTYPE *fn_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_WICStmMem)(void *, BYTE *, DWORD);
    /* IWICBitmapDecoder */
    typedef HRESULT (STDMETHODCALLTYPE *fn_DecGetFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DecGetCount)(void *, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_DecGetFrame)(void *, UINT, void **);
    /* IWICBitmapEncoder / FrameEncode */
    typedef HRESULT (STDMETHODCALLTYPE *fn_EncInit)(void *, void *, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EncNewFrame)(void *, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EncCommit)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FEncInit)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FEncSetSize)(void *, UINT, UINT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FEncSetFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FEncWritePx)(void *, UINT, UINT, UINT, BYTE *);

    fn_CoCreateInstance pCoCreate = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
    fn_CreateStreamOnHGlobal pCreateStm = (fn_CreateStreamOnHGlobal)gpa("ole32.dll", "CreateStreamOnHGlobal");
    fn_WICProxy pWICProxy = (fn_WICProxy)gpa("windowscodecs.dll", "WICCreateImagingFactory_Proxy");

    void *fac = NULL, *tmp = NULL;
    const double d_nan = bits_f64(0x7ff8000000000000ULL);

    /* 2a. Factory creation (CoCreateInstance + WICCreateImagingFactory_Proxy) */
    if (pCoCreate) {
        CALL_HR("wic.fac.cocreate", pCoCreate(&SW_CLSID_WICImagingFactory, NULL, 1u /*CLSCTX_INPROC_SERVER*/, &SW_IID_IWICImagingFactory, &fac),
                E("nn=%d", fac != NULL));
        tmp = NULL;
        CALL_HR("wic.fac.cocreate_badiid", pCoCreate(&SW_CLSID_WICImagingFactory, NULL, 1u, &SW_GUID_NULL, &tmp),
                E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("wic.fac.cocreate_nullout", pCoCreate(&SW_CLSID_WICImagingFactory, NULL, 1u, &SW_IID_IWICImagingFactory, NULL), "-");
    } else {
        emit_skip("wic.fac.cocreate", "no_ole32");
        emit_skip("wic.fac.cocreate_badiid", "no_ole32");
        emit_skip("wic.fac.cocreate_nullout", "no_ole32");
    }

    if (pWICProxy) {
        tmp = NULL;
        CALL_HR("wic.fac.proxy_sdk1", pWICProxy(0x0236u, &tmp), E("nn=%d", tmp != NULL));
        if (!fac && tmp) fac = tmp;
        else safe_release(&tmp);
        tmp = NULL;
        CALL_HR("wic.fac.proxy_sdk2", pWICProxy(0x0237u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        tmp = NULL;
        CALL_HR("wic.fac.proxy_badver0", pWICProxy(0u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        tmp = NULL;
        CALL_HR("wic.fac.proxy_badver99", pWICProxy(0x9999u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("wic.fac.proxy_nullout", pWICProxy(0x0236u, NULL), "-");
    } else {
        emit_skip("wic.fac.proxy_sdk1", "no_proxy");
        emit_skip("wic.fac.proxy_sdk2", "no_proxy");
        emit_skip("wic.fac.proxy_badver0", "no_proxy");
        emit_skip("wic.fac.proxy_badver99", "no_proxy");
        emit_skip("wic.fac.proxy_nullout", "no_proxy");
    }

    if (fac) {
        tmp = NULL;
        CALL_HR("wic.fac.qi_iunk",  COM_FN(fn_QI, fac, 0)(fac, &SW_IID_IUnknown, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("wic.fac.qi_bogus", COM_FN(fn_QI, fac, 0)(fac, &SW_GUID_BOGUS, &tmp), E("nn=%d", tmp != NULL));
    } else {
        emit_skip("wic.fac.qi_iunk", "no_fac");
        emit_skip("wic.fac.qi_bogus", "no_fac");
    }

    /* 2b. CreateBitmap matrix */
    void *bmp = NULL;
    {
        static const struct { const char *k; UINT w, h; const GUID *fmt; UINT opt; int null_out; } bcases[] = {
            { "wic.bmp.4x4_bgra_load",   4, 4, &SW_WIC_FMT_32BGRA,  2, 0 },
            { "wic.bmp.4x4_bgra_nocache",4, 4, &SW_WIC_FMT_32BGRA,  0, 0 },
            { "wic.bmp.4x4_bgra_demand", 4, 4, &SW_WIC_FMT_32BGRA,  1, 0 },
            { "wic.bmp.4x4_bgra_opt3",   4, 4, &SW_WIC_FMT_32BGRA,  3, 0 },
            { "wic.bmp.4x4_bgra_opt99",  4, 4, &SW_WIC_FMT_32BGRA, 99, 0 },
            { "wic.bmp.4x4_rgba",        4, 4, &SW_WIC_FMT_32RGBA,  2, 0 },
            { "wic.bmp.4x4_24rgb",       4, 4, &SW_WIC_FMT_24RGB,   2, 0 },
            { "wic.bmp.4x4_24bgr",       4, 4, &SW_WIC_FMT_24BGR,   2, 0 },
            { "wic.bmp.4x4_8gray",       4, 4, &SW_WIC_FMT_8GRAY,   2, 0 },
            { "wic.bmp.4x4_dontcare",    4, 4, &SW_WIC_FMT_DONTCARE,2, 0 },
            { "wic.bmp.4x4_badfmt",      4, 4, &SW_GUID_BOGUS,      2, 0 },
            { "wic.bmp.4x4_nullfmt",     4, 4, NULL,                2, 0 },
            { "wic.bmp.0x0",             0, 0, &SW_WIC_FMT_32BGRA,  2, 0 },
            { "wic.bmp.1x0",             1, 0, &SW_WIC_FMT_32BGRA,  2, 0 },
            { "wic.bmp.0x1",             0, 1, &SW_WIC_FMT_32BGRA,  2, 0 },
            { "wic.bmp.null_out",        4, 4, &SW_WIC_FMT_32BGRA,  2, 1 },
        };
        for (size_t i = 0; i < CNT(bcases); i++) {
            if (!fac) { emit_skip(bcases[i].k, "no_fac"); continue; }
            tmp = NULL;
            CALL_HR(bcases[i].k,
                    COM_FN(fn_WICCreateBmp, fac, 17)(fac, bcases[i].w, bcases[i].h,
                        bcases[i].fmt, bcases[i].opt, bcases[i].null_out ? NULL : &tmp),
                    E("nn=%d", (!bcases[i].null_out && tmp != NULL) ? 1 : 0));
            if (i == 0 && tmp && !bmp) bmp = tmp;
            else safe_release(&tmp);
        }
    }

    /* 2c. IWICBitmap properties, Lock, write deterministic pattern, CopyPixels */
    if (bmp) {
        UINT w = 0, h = 0;
        GUID pf = SW_GUID_NULL;
        double dx = -1.0, dy = -1.0;

        CALL_HR("wic.bmp.getsize",      COM_FN(fn_SrcGetSize, bmp, 3)(bmp, &w, &h), E("w=%u;h=%u", w, h));
        CALL_HR("wic.bmp.getsize_nw",   COM_FN(fn_SrcGetSize, bmp, 3)(bmp, NULL, &h), "-");
        CALL_HR("wic.bmp.getsize_nh",   COM_FN(fn_SrcGetSize, bmp, 3)(bmp, &w, NULL), "-");
        CALL_HR("wic.bmp.getfmt",       COM_FN(fn_SrcGetFmt, bmp, 4)(bmp, &pf), E("bgra=%d", guid_eq(&pf, &SW_WIC_FMT_32BGRA)));
        CALL_HR("wic.bmp.getfmt_null",  COM_FN(fn_SrcGetFmt, bmp, 4)(bmp, NULL), "-");
        CALL_HR("wic.bmp.getres_def",   COM_FN(fn_SrcGetRes, bmp, 5)(bmp, &dx, &dy), E("x=%d;y=%d", (int)dx, (int)dy));
        CALL_HR("wic.bmp.getres_nx",    COM_FN(fn_SrcGetRes, bmp, 5)(bmp, NULL, &dy), "-");
        CALL_HR("wic.bmp.setres_72_144",COM_FN(fn_BmpSetRes, bmp, 10)(bmp, 72.0, 144.0), "-");
        dx = dy = -1.0;
        CALL_HR("wic.bmp.getres_after", COM_FN(fn_SrcGetRes, bmp, 5)(bmp, &dx, &dy), E("x=%d;y=%d", (int)dx, (int)dy));
        CALL_HR("wic.bmp.setres_0x",    COM_FN(fn_BmpSetRes, bmp, 10)(bmp, 0.0, 96.0), "-");
        CALL_HR("wic.bmp.setres_0y",    COM_FN(fn_BmpSetRes, bmp, 10)(bmp, 96.0, 0.0), "-");
        CALL_HR("wic.bmp.setres_neg",   COM_FN(fn_BmpSetRes, bmp, 10)(bmp, -96.0, 96.0), "-");
        CALL_HR("wic.bmp.setres_nan",   COM_FN(fn_BmpSetRes, bmp, 10)(bmp, d_nan, 96.0), "-");
        COM_FN(fn_BmpSetRes, bmp, 10)(bmp, 96.0, 96.0);

        /* Lock matrix + write deterministic 4x4 BGRA pixels */
        SW_WICRect r_full = { 0, 0, 4, 4 };
        SW_WICRect r_sub  = { 1, 1, 2, 2 };
        SW_WICRect r_oob  = { 3, 3, 4, 4 };
        SW_WICRect r_neg  = { -1, 0, 2, 2 };
        SW_WICRect r_zero = { 0, 0, 0, 0 };
        void *lck = NULL;

        CALL_HR("wic.lock.write_full", COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_full, 2u, &lck), E("nn=%d", lck != NULL));
        if (lck) {
            UINT lw = 0, lh = 0, stride = 0, bufsz = 0;
            BYTE *ptr = NULL;
            GUID lpf = SW_GUID_NULL;
            CALL_HR("wic.lock.getsize",   COM_FN(fn_SrcGetSize, lck, 3)(lck, &lw, &lh), E("w=%u;h=%u", lw, lh));
            CALL_HR("wic.lock.getstride", COM_FN(fn_LckStride, lck, 4)(lck, &stride), E("ge16=%d;st=%u", stride >= 16u, stride));
            CALL_HR("wic.lock.getfmt",    COM_FN(fn_SrcGetFmt, lck, 6)(lck, &lpf), E("bgra=%d", guid_eq(&lpf, &SW_WIC_FMT_32BGRA)));
            CALL_HR("wic.lock.getdata",   COM_FN(fn_LckData, lck, 5)(lck, &bufsz, &ptr), E("nn=%d;ge64=%d", ptr != NULL, bufsz >= 64u));
            CALL_HR("wic.lock.getdata_ns",COM_FN(fn_LckData, lck, 5)(lck, NULL, &ptr), "-");
            CALL_HR("wic.lock.getdata_np",COM_FN(fn_LckData, lck, 5)(lck, &bufsz, NULL), "-");
            if (ptr && stride >= 16u && bufsz >= stride * 4u) {
                for (UINT y = 0; y < 4; y++) {
                    for (UINT x = 0; x < 4; x++) {
                        BYTE *px = ptr + y * stride + x * 4;
                        px[0] = (BYTE)(10u + x * 20u);          /* B */
                        px[1] = (BYTE)(30u + y * 40u);          /* G */
                        px[2] = (BYTE)(100u + x * 10u + y * 20u);/* R */
                        px[3] = 255u;                           /* A */
                    }
                }
            }
            safe_release(&lck);
        } else {
            static const char *const sk[] = {
                "wic.lock.getsize", "wic.lock.getstride", "wic.lock.getfmt",
                "wic.lock.getdata", "wic.lock.getdata_ns", "wic.lock.getdata_np"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_lock");
        }

        CALL_HR("wic.lock.read_nullrect", COM_FN(fn_BmpLock, bmp, 8)(bmp, NULL, 1u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.rw_sub",   COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_sub, 3u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.oob",      COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_oob, 1u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.neg",      COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_neg, 1u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.zero",     COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_zero, 1u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.flags0",   COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_full, 0u, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.flags_bad",COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_full, 0xFFu, &lck), E("nn=%d", lck != NULL));
        safe_release(&lck);
        CALL_HR("wic.lock.null_out", COM_FN(fn_BmpLock, bmp, 8)(bmp, &r_full, 1u, NULL), "-");

        /* CopyPixels matrix */
        BYTE cp[64];
        memset(cp, 0xA5, sizeof(cp));
        CALL_HR("wic.copy.full", COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, NULL, 16u, 64u, cp),
                E("p0=%02x%02x%02x%02x;p15=%02x%02x%02x%02x", cp[0], cp[1], cp[2], cp[3], cp[60], cp[61], cp[62], cp[63]));
        memset(cp, 0xA5, sizeof(cp));
        CALL_HR("wic.copy.sub", COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, &r_sub, 8u, 16u, cp),
                E("p0=%02x%02x%02x%02x;p3=%02x%02x%02x%02x", cp[0], cp[1], cp[2], cp[3], cp[12], cp[13], cp[14], cp[15]));
        CALL_HR("wic.copy.oob",        COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, &r_oob, 16u, 64u, cp), "-");
        CALL_HR("wic.copy.neg",        COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, &r_neg, 16u, 64u, cp), "-");
        CALL_HR("wic.copy.zero_stride",COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, NULL, 0u, 64u, cp), "-");
        CALL_HR("wic.copy.small_stride",COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, NULL, 8u, 64u, cp), "-");
        CALL_HR("wic.copy.small_buf",  COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, NULL, 16u, 8u, cp), "-");
        CALL_HR("wic.copy.null_buf",   COM_FN(fn_SrcCopyPx, bmp, 7)(bmp, NULL, 16u, 64u, NULL), "-");
    } else {
        static const char *const sk[] = {
            "wic.bmp.getsize", "wic.bmp.getsize_nw", "wic.bmp.getsize_nh", "wic.bmp.getfmt",
            "wic.bmp.getfmt_null", "wic.bmp.getres_def", "wic.bmp.getres_nx", "wic.bmp.setres_72_144",
            "wic.bmp.getres_after", "wic.bmp.setres_0x", "wic.bmp.setres_0y", "wic.bmp.setres_neg",
            "wic.bmp.setres_nan", "wic.lock.write_full", "wic.lock.getsize", "wic.lock.getstride",
            "wic.lock.getfmt", "wic.lock.getdata", "wic.lock.getdata_ns", "wic.lock.getdata_np",
            "wic.lock.read_nullrect", "wic.lock.rw_sub", "wic.lock.oob", "wic.lock.neg", "wic.lock.zero",
            "wic.lock.flags0", "wic.lock.flags_bad", "wic.lock.null_out", "wic.copy.full", "wic.copy.sub",
            "wic.copy.oob", "wic.copy.neg", "wic.copy.zero_stride", "wic.copy.small_stride",
            "wic.copy.small_buf", "wic.copy.null_buf"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_bmp");
    }

    /* 2d. FormatConverter */
    if (fac && bmp) {
        void *fc = NULL;
        CALL_HR("wic.conv.create", COM_FN(fn_WICCreateObj, fac, 10)(fac, &fc), E("nn=%d", fc != NULL));
        CALL_HR("wic.conv.create_null", COM_FN(fn_WICCreateObj, fac, 10)(fac, NULL), "-");
        if (fc) {
            static const struct { const char *k; const GUID *s, *d; } cc[] = {
                { "wic.conv.can.bgra_rgba",  &SW_WIC_FMT_32BGRA, &SW_WIC_FMT_32RGBA },
                { "wic.conv.can.bgra_24rgb", &SW_WIC_FMT_32BGRA, &SW_WIC_FMT_24RGB },
                { "wic.conv.can.bgra_24bgr", &SW_WIC_FMT_32BGRA, &SW_WIC_FMT_24BGR },
                { "wic.conv.can.bgra_8gray", &SW_WIC_FMT_32BGRA, &SW_WIC_FMT_8GRAY },
                { "wic.conv.can.8gray_bgra", &SW_WIC_FMT_8GRAY,  &SW_WIC_FMT_32BGRA },
                { "wic.conv.can.bgra_bad",   &SW_WIC_FMT_32BGRA, &SW_GUID_BOGUS },
                { "wic.conv.can.bad_bgra",   &SW_GUID_BOGUS,     &SW_WIC_FMT_32BGRA },
                { "wic.conv.can.null_src",   NULL,               &SW_WIC_FMT_32BGRA },
                { "wic.conv.can.null_dst",   &SW_WIC_FMT_32BGRA, NULL },
            };
            for (size_t i = 0; i < CNT(cc); i++) {
                BOOL can = -1;
                CALL_HR(cc[i].k, COM_FN(fn_FCCanConv, fc, 9)(fc, cc[i].s, cc[i].d, &can), E("can=%d", tri_bool(can)));
            }
            CALL_HR("wic.conv.can.null_out", COM_FN(fn_FCCanConv, fc, 9)(fc, &SW_WIC_FMT_32BGRA, &SW_WIC_FMT_32RGBA, NULL), "-");
            CALL_HR("wic.conv.init_nullsrc", COM_FN(fn_FCInit, fc, 8)(fc, NULL, &SW_WIC_FMT_32RGBA, 0, NULL, 0.0, 0), "-");
            CALL_HR("wic.conv.init_baddst",  COM_FN(fn_FCInit, fc, 8)(fc, bmp, &SW_GUID_BOGUS, 0, NULL, 0.0, 0), "-");

            BYTE out[64];
            memset(out, 0, sizeof(out));
            CALL_HR("wic.conv.init_rgba", COM_FN(fn_FCInit, fc, 8)(fc, bmp, &SW_WIC_FMT_32RGBA, 0, NULL, 0.0, 0), "-");
            CALL_HR("wic.conv.copy_rgba", COM_FN(fn_SrcCopyPx, fc, 7)(fc, NULL, 16u, 64u, out),
                    E("p0=%02x%02x%02x%02x;p15=%02x%02x%02x%02x", out[0], out[1], out[2], out[3], out[60], out[61], out[62], out[63]));
            CALL_HR("wic.conv.reinit",    COM_FN(fn_FCInit, fc, 8)(fc, bmp, &SW_WIC_FMT_24RGB, 0, NULL, 0.0, 0), "-");
            safe_release(&fc);

            /* Fresh converter for BGRA -> 24bppRGB */
            if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 10)(fac, &fc)) && fc) {
                memset(out, 0, sizeof(out));
                CALL_HR("wic.conv.init_24rgb", COM_FN(fn_FCInit, fc, 8)(fc, bmp, &SW_WIC_FMT_24RGB, 0, NULL, 0.0, 0), "-");
                CALL_HR("wic.conv.copy_24rgb", COM_FN(fn_SrcCopyPx, fc, 7)(fc, NULL, 12u, 48u, out),
                        E("p0=%02x%02x%02x;p1=%02x%02x%02x", out[0], out[1], out[2], out[3], out[4], out[5]));
                safe_release(&fc);
            } else {
                emit_skip("wic.conv.init_24rgb", "no_fc");
                emit_skip("wic.conv.copy_24rgb", "no_fc");
            }
            /* Fresh converter for BGRA -> 8bppGray */
            if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 10)(fac, &fc)) && fc) {
                memset(out, 0, sizeof(out));
                CALL_HR("wic.conv.init_8gray", COM_FN(fn_FCInit, fc, 8)(fc, bmp, &SW_WIC_FMT_8GRAY, 0, NULL, 0.0, 0), "-");
                CALL_HR("wic.conv.copy_8gray", COM_FN(fn_SrcCopyPx, fc, 7)(fc, NULL, 4u, 16u, out),
                        E("g0_gt0=%d;mono=%d", out[0] > 0u, out[15] > out[0]));
                safe_release(&fc);
            } else {
                emit_skip("wic.conv.init_8gray", "no_fc");
                emit_skip("wic.conv.copy_8gray", "no_fc");
            }
        } else {
            static const char *const sk[] = {
                "wic.conv.can.bgra_rgba", "wic.conv.can.bgra_24rgb", "wic.conv.can.bgra_24bgr",
                "wic.conv.can.bgra_8gray", "wic.conv.can.8gray_bgra", "wic.conv.can.bgra_bad",
                "wic.conv.can.bad_bgra", "wic.conv.can.null_src", "wic.conv.can.null_dst",
                "wic.conv.can.null_out", "wic.conv.init_nullsrc", "wic.conv.init_baddst",
                "wic.conv.init_rgba", "wic.conv.copy_rgba", "wic.conv.reinit",
                "wic.conv.init_24rgb", "wic.conv.copy_24rgb", "wic.conv.init_8gray", "wic.conv.copy_8gray"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_fc");
        }
    } else {
        static const char *const sk[] = {
            "wic.conv.create", "wic.conv.create_null",
            "wic.conv.can.bgra_rgba", "wic.conv.can.bgra_24rgb", "wic.conv.can.bgra_24bgr",
            "wic.conv.can.bgra_8gray", "wic.conv.can.8gray_bgra", "wic.conv.can.bgra_bad",
            "wic.conv.can.bad_bgra", "wic.conv.can.null_src", "wic.conv.can.null_dst",
            "wic.conv.can.null_out", "wic.conv.init_nullsrc", "wic.conv.init_baddst",
            "wic.conv.init_rgba", "wic.conv.copy_rgba", "wic.conv.reinit",
            "wic.conv.init_24rgb", "wic.conv.copy_24rgb", "wic.conv.init_8gray", "wic.conv.copy_8gray"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_parent");
    }

    /* 2e. BitmapScaler */
    if (fac && bmp) {
        void *sc = NULL;
        UINT sw = 0, sh = 0;
        BYTE sb[16];
        CALL_HR("wic.scale.create_null", COM_FN(fn_WICCreateObj, fac, 11)(fac, NULL), "-");
        CALL_HR("wic.scale.create",      COM_FN(fn_WICCreateObj, fac, 11)(fac, &sc), E("nn=%d", sc != NULL));
        if (sc) {
            CALL_HR("wic.scale.0x0",     COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 0, 0, 0), "-");
            CALL_HR("wic.scale.4x0",     COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 4, 0, 0), "-");
            CALL_HR("wic.scale.0x4",     COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 0, 4, 0), "-");
            CALL_HR("wic.scale.nullsrc", COM_FN(fn_ScaleInit, sc, 8)(sc, NULL, 2, 2, 0), "-");
            CALL_HR("wic.scale.badmode", COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 2, 2, 99u), "-");
            CALL_HR("wic.scale.2x2_nn",  COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 2, 2, 0), "-");
            CALL_HR("wic.scale.getsize", COM_FN(fn_SrcGetSize, sc, 3)(sc, &sw, &sh), E("w=%u;h=%u", sw, sh));
            memset(sb, 0, sizeof(sb));
            CALL_HR("wic.scale.copy",    COM_FN(fn_SrcCopyPx, sc, 7)(sc, NULL, 8u, 16u, sb),
                    E("a0=%u;a3=%u", sb[3], sb[15]));
            CALL_HR("wic.scale.reinit",  COM_FN(fn_ScaleInit, sc, 8)(sc, bmp, 8, 8, 1), "-");
            safe_release(&sc);
        } else {
            static const char *const sk[] = {
                "wic.scale.0x0", "wic.scale.4x0", "wic.scale.0x4", "wic.scale.nullsrc",
                "wic.scale.badmode", "wic.scale.2x2_nn", "wic.scale.getsize", "wic.scale.copy", "wic.scale.reinit"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_sc");
        }
    } else {
        static const char *const sk[] = {
            "wic.scale.create_null", "wic.scale.create", "wic.scale.0x0", "wic.scale.4x0", "wic.scale.0x4",
            "wic.scale.nullsrc", "wic.scale.badmode", "wic.scale.2x2_nn", "wic.scale.getsize",
            "wic.scale.copy", "wic.scale.reinit"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_parent");
    }

    /* 2f. BitmapClipper */
    if (fac && bmp) {
        void *cl = NULL;
        SW_WICRect r_ok = { 1, 1, 2, 2 }, r_oob = { 3, 3, 2, 2 }, r_neg = { -1, 0, 2, 2 }, r_z = { 0, 0, 0, 0 };
        UINT cw = 0, ch = 0;
        BYTE cb[16];
        CALL_HR("wic.clip.create_null", COM_FN(fn_WICCreateObj, fac, 12)(fac, NULL), "-");
        CALL_HR("wic.clip.create",      COM_FN(fn_WICCreateObj, fac, 12)(fac, &cl), E("nn=%d", cl != NULL));
        if (cl) {
            CALL_HR("wic.clip.nullsrc", COM_FN(fn_ClipInit, cl, 8)(cl, NULL, &r_ok), "-");
            CALL_HR("wic.clip.nullrect",COM_FN(fn_ClipInit, cl, 8)(cl, bmp, NULL), "-");
            CALL_HR("wic.clip.oob",     COM_FN(fn_ClipInit, cl, 8)(cl, bmp, &r_oob), "-");
            CALL_HR("wic.clip.neg",     COM_FN(fn_ClipInit, cl, 8)(cl, bmp, &r_neg), "-");
            CALL_HR("wic.clip.zero",    COM_FN(fn_ClipInit, cl, 8)(cl, bmp, &r_z), "-");
            CALL_HR("wic.clip.ok",      COM_FN(fn_ClipInit, cl, 8)(cl, bmp, &r_ok), "-");
            CALL_HR("wic.clip.getsize", COM_FN(fn_SrcGetSize, cl, 3)(cl, &cw, &ch), E("w=%u;h=%u", cw, ch));
            memset(cb, 0, sizeof(cb));
            CALL_HR("wic.clip.copy",    COM_FN(fn_SrcCopyPx, cl, 7)(cl, NULL, 8u, 16u, cb),
                    E("p0=%02x%02x%02x%02x", cb[0], cb[1], cb[2], cb[3]));
            CALL_HR("wic.clip.reinit",  COM_FN(fn_ClipInit, cl, 8)(cl, bmp, &r_ok), "-");
            safe_release(&cl);
        } else {
            static const char *const sk[] = {
                "wic.clip.nullsrc", "wic.clip.nullrect", "wic.clip.oob", "wic.clip.neg",
                "wic.clip.zero", "wic.clip.ok", "wic.clip.getsize", "wic.clip.copy", "wic.clip.reinit"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_cl");
        }
    } else {
        static const char *const sk[] = {
            "wic.clip.create_null", "wic.clip.create", "wic.clip.nullsrc", "wic.clip.nullrect",
            "wic.clip.oob", "wic.clip.neg", "wic.clip.zero", "wic.clip.ok", "wic.clip.getsize",
            "wic.clip.copy", "wic.clip.reinit"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_parent");
    }

    /* 2g. BitmapFlipRotator */
    if (fac && bmp) {
        CALL_HR("wic.flip.create_null", COM_FN(fn_WICCreateObj, fac, 13)(fac, NULL), "-");
        static const struct { const char *k; UINT opt; int nullsrc; } flcases[] = {
            { "wic.flip.rot0",      0x00u, 0 },
            { "wic.flip.rot90",     0x01u, 0 },
            { "wic.flip.rot180",    0x02u, 0 },
            { "wic.flip.rot270",    0x03u, 0 },
            { "wic.flip.fliph",     0x08u, 0 },
            { "wic.flip.flipv",     0x10u, 0 },
            { "wic.flip.bad_0x100", 0x100u, 0 },
            { "wic.flip.nullsrc",   0x00u, 1 },
        };
        for (size_t i = 0; i < CNT(flcases); i++) {
            void *fr = NULL;
            if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 13)(fac, &fr)) && fr) {
                PROBE_TRY(flcases[i].k, {
                    BYTE fb[64];
                    memset(fb, 0, sizeof(fb));
                    HRESULT ihr = COM_FN(fn_FlipInit, fr, 8)(fr, flcases[i].nullsrc ? NULL : bmp, flcases[i].opt);
                    if (SUCCEEDED(ihr)) {
                        COM_FN(fn_SrcCopyPx, fr, 7)(fr, NULL, 16u, 64u, fb);
                        emit_hr(_pk, ihr, E("p0=%02x%02x%02x%02x", fb[0], fb[1], fb[2], fb[3]));
                    } else {
                        emit_hr(_pk, ihr, "-");
                    }
                });
                safe_release(&fr);
            } else {
                emit_skip(flcases[i].k, "no_fr");
            }
        }
    } else {
        static const char *const sk[] = {
            "wic.flip.create_null", "wic.flip.rot0", "wic.flip.rot90", "wic.flip.rot180",
            "wic.flip.rot270", "wic.flip.fliph", "wic.flip.flipv", "wic.flip.bad_0x100", "wic.flip.nullsrc"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_parent");
    }

    /* 2h. WICStream + CreateDecoderFromStream (BMP, PNG, truncated, garbage) */
    if (fac) {
        BYTE bmp_buf[sizeof(g_bmp_1x1)], png_buf[sizeof(g_png_1x1)], garb[16];
        memcpy(bmp_buf, g_bmp_1x1, sizeof(g_bmp_1x1));
        memcpy(png_buf, g_png_1x1, sizeof(g_png_1x1));
        memset(garb, 0xCC, sizeof(garb));

        CALL_HR("wic.stm.create_null", COM_FN(fn_WICCreateObj, fac, 14)(fac, NULL), "-");
        void *stm = NULL;
        CALL_HR("wic.stm.create", COM_FN(fn_WICCreateObj, fac, 14)(fac, &stm), E("nn=%d", stm != NULL));
        if (stm) {
            CALL_HR("wic.stm.mem_null", COM_FN(fn_WICStmMem, stm, 16)(stm, NULL, 10u), "-");
            CALL_HR("wic.stm.mem_bmp",  COM_FN(fn_WICStmMem, stm, 16)(stm, bmp_buf, (DWORD)sizeof(bmp_buf)), "-");
            CALL_HR("wic.stm.reinit",   COM_FN(fn_WICStmMem, stm, 16)(stm, bmp_buf, (DWORD)sizeof(bmp_buf)), "-");
            void *dec = NULL;
            CALL_HR("wic.dec.bmp_from_stm", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, stm, NULL, 1u, &dec), E("nn=%d", dec != NULL));
            if (dec) {
                GUID cf = SW_GUID_NULL; UINT cnt = 0; void *fr = NULL;
                CALL_HR("wic.dec.bmp_cfmt",  COM_FN(fn_DecGetFmt, dec, 5)(dec, &cf), E("bmp=%d", guid_eq(&cf, &SW_WIC_CONTAINER_BMP)));
                CALL_HR("wic.dec.bmp_count", COM_FN(fn_DecGetCount, dec, 12)(dec, &cnt), E("cnt=%u", cnt));
                CALL_HR("wic.dec.bmp_fr0",   COM_FN(fn_DecGetFrame, dec, 13)(dec, 0, &fr), E("nn=%d", fr != NULL));
                CALL_HR("wic.dec.bmp_fr1",   COM_FN(fn_DecGetFrame, dec, 13)(dec, 1, &tmp), "-");
                safe_release(&tmp);
                if (fr) {
                    UINT fw = 0, fh = 0; BYTE px[4] = {0,0,0,0};
                    CALL_HR("wic.dec.bmp_size", COM_FN(fn_SrcGetSize, fr, 3)(fr, &fw, &fh), E("w=%u;h=%u", fw, fh));
                    CALL_HR("wic.dec.bmp_copy", COM_FN(fn_SrcCopyPx, fr, 7)(fr, NULL, 4u, 4u, px),
                            E("px=%02x%02x%02x", px[0], px[1], px[2]));
                    safe_release(&fr);
                } else {
                    emit_skip("wic.dec.bmp_size", "no_fr");
                    emit_skip("wic.dec.bmp_copy", "no_fr");
                }
                safe_release(&dec);
            } else {
                static const char *const sk[] = {
                    "wic.dec.bmp_cfmt", "wic.dec.bmp_count", "wic.dec.bmp_fr0", "wic.dec.bmp_fr1",
                    "wic.dec.bmp_size", "wic.dec.bmp_copy"
                };
                for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_dec");
            }
            safe_release(&stm);
        } else {
            static const char *const sk[] = {
                "wic.stm.mem_null", "wic.stm.mem_bmp", "wic.stm.reinit", "wic.dec.bmp_from_stm",
                "wic.dec.bmp_cfmt", "wic.dec.bmp_count", "wic.dec.bmp_fr0", "wic.dec.bmp_fr1",
                "wic.dec.bmp_size", "wic.dec.bmp_copy"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_stm");
        }

        /* PNG decode */
        if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 14)(fac, &stm)) && stm) {
            COM_FN(fn_WICStmMem, stm, 16)(stm, png_buf, (DWORD)sizeof(png_buf));
            void *dec = NULL;
            CALL_HR("wic.dec.png_from_stm", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, stm, NULL, 1u, &dec), E("nn=%d", dec != NULL));
            if (dec) {
                GUID cf = SW_GUID_NULL; UINT cnt = 0; void *fr = NULL;
                CALL_HR("wic.dec.png_cfmt",  COM_FN(fn_DecGetFmt, dec, 5)(dec, &cf), E("png=%d", guid_eq(&cf, &SW_WIC_CONTAINER_PNG)));
                CALL_HR("wic.dec.png_count", COM_FN(fn_DecGetCount, dec, 12)(dec, &cnt), E("cnt=%u", cnt));
                CALL_HR("wic.dec.png_fr0",   COM_FN(fn_DecGetFrame, dec, 13)(dec, 0, &fr), E("nn=%d", fr != NULL));
                if (fr) {
                    UINT fw = 0, fh = 0; BYTE px[4] = {0,0,0,0};
                    CALL_HR("wic.dec.png_size", COM_FN(fn_SrcGetSize, fr, 3)(fr, &fw, &fh), E("w=%u;h=%u", fw, fh));
                    /* Convert to 32bppBGRA for deterministic pixel verification regardless of decoder native format */
                    void *fc2 = NULL;
                    if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 10)(fac, &fc2)) && fc2 &&
                        SUCCEEDED(COM_FN(fn_FCInit, fc2, 8)(fc2, fr, &SW_WIC_FMT_32BGRA, 0, NULL, 0.0, 0))) {
                        CALL_HR("wic.dec.png_px", COM_FN(fn_SrcCopyPx, fc2, 7)(fc2, NULL, 4u, 4u, px),
                                E("bgra=%02x%02x%02x%02x", px[0], px[1], px[2], px[3]));
                    } else {
                        emit_skip("wic.dec.png_px", "no_conv");
                    }
                    safe_release(&fc2);
                    safe_release(&fr);
                } else {
                    emit_skip("wic.dec.png_size", "no_fr");
                    emit_skip("wic.dec.png_px", "no_fr");
                }
                safe_release(&dec);
            } else {
                static const char *const sk[] = {
                    "wic.dec.png_cfmt", "wic.dec.png_count", "wic.dec.png_fr0", "wic.dec.png_size", "wic.dec.png_px"
                };
                for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_dec");
            }
            safe_release(&stm);
        } else {
            static const char *const sk[] = {
                "wic.dec.png_from_stm", "wic.dec.png_cfmt", "wic.dec.png_count",
                "wic.dec.png_fr0", "wic.dec.png_size", "wic.dec.png_px"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_stm");
        }

        /* Truncated PNG, garbage, NULL stream, NULL out */
        if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 14)(fac, &stm)) && stm) {
            COM_FN(fn_WICStmMem, stm, 16)(stm, png_buf, 16u);
            tmp = NULL;
            CALL_HR("wic.dec.trunc_png", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, stm, NULL, 1u, &tmp), E("nn=%d", tmp != NULL));
            safe_release(&tmp);
            safe_release(&stm);
        } else {
            emit_skip("wic.dec.trunc_png", "no_stm");
        }
        if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 14)(fac, &stm)) && stm) {
            COM_FN(fn_WICStmMem, stm, 16)(stm, garb, 16u);
            tmp = NULL;
            CALL_HR("wic.dec.garbage", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, stm, NULL, 1u, &tmp), E("nn=%d", tmp != NULL));
            safe_release(&tmp);
            safe_release(&stm);
        } else {
            emit_skip("wic.dec.garbage", "no_stm");
        }
        tmp = NULL;
        CALL_HR("wic.dec.null_stm", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, NULL, NULL, 1u, &tmp), "-");
        safe_release(&tmp);
        CALL_HR("wic.dec.null_out", COM_FN(fn_WICCreateDecStm, fac, 4)(fac, NULL, NULL, 1u, NULL), "-");

        /* 2i. CreateEncoder + PNG & BMP round-trip decode verify */
        tmp = NULL;
        CALL_HR("wic.enc.bad_fmt",  COM_FN(fn_WICCreateEnc, fac, 8)(fac, &SW_GUID_BOGUS, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("wic.enc.null_out", COM_FN(fn_WICCreateEnc, fac, 8)(fac, &SW_WIC_CONTAINER_PNG, NULL, NULL), "-");

        static const struct { const char *tag; const GUID *cfmt; } rt[] = {
            { "png", &SW_WIC_CONTAINER_PNG },
            { "bmp", &SW_WIC_CONTAINER_BMP },
        };
        BYTE src2x2[16] = {
            0x10, 0x20, 0x30, 0xFF,   0x40, 0x50, 0x60, 0xFF,
            0x70, 0x80, 0x90, 0xFF,   0xA0, 0xB0, 0xC0, 0xFF
        };
        for (size_t r = 0; r < CNT(rt); r++) {
            char k1[64], k2[64], k3[64], k4[64], k5[64], k6[64];
            snprintf(k1, sizeof(k1), "wic.enc.%s.create", rt[r].tag);
            snprintf(k2, sizeof(k2), "wic.enc.%s.init", rt[r].tag);
            snprintf(k3, sizeof(k3), "wic.enc.%s.frame_commit", rt[r].tag);
            snprintf(k4, sizeof(k4), "wic.enc.%s.commit", rt[r].tag);
            snprintf(k5, sizeof(k5), "wic.enc.%s.rt_decode", rt[r].tag);
            snprintf(k6, sizeof(k6), "wic.enc.%s.rt_verify", rt[r].tag);

            void *enc = NULL, *istm = NULL, *fe = NULL;
            CALL_HR(k1, COM_FN(fn_WICCreateEnc, fac, 8)(fac, rt[r].cfmt, NULL, &enc), E("nn=%d", enc != NULL));
            if (enc && pCreateStm && SUCCEEDED(pCreateStm(NULL, TRUE, &istm)) && istm) {
                CALL_HR(k2, COM_FN(fn_EncInit, enc, 3)(enc, istm, 2u /*NoCache*/), "-");
                HRESULT hr_fc = E_FAIL;
                if (SUCCEEDED(COM_FN(fn_EncNewFrame, enc, 10)(enc, &fe, NULL)) && fe) {
                    GUID pfmt = SW_WIC_FMT_32BGRA;
                    if (SUCCEEDED(COM_FN(fn_FEncInit, fe, 3)(fe, NULL)) &&
                        SUCCEEDED(COM_FN(fn_FEncSetSize, fe, 4)(fe, 2, 2)) &&
                        SUCCEEDED(COM_FN(fn_FEncSetFmt, fe, 6)(fe, &pfmt)) &&
                        SUCCEEDED(COM_FN(fn_FEncWritePx, fe, 10)(fe, 2, 8, 16, src2x2))) {
                        hr_fc = COM_FN(fn_EncCommit, fe, 12)(fe);
                    }
                    safe_release(&fe);
                }
                emit_hr(k3, hr_fc, "-");
                CALL_HR(k4, COM_FN(fn_EncCommit, enc, 11)(enc), "-");

                LARGE_INTEGER zero;
                zero.QuadPart = 0;
                COM_FN(fn_StmSeek, istm, 5)(istm, zero, 0 /*STREAM_SEEK_SET*/, NULL);
                void *dec = NULL;
                CALL_HR(k5, COM_FN(fn_WICCreateDecStm, fac, 4)(fac, istm, NULL, 1u, &dec), E("nn=%d", dec != NULL));
                if (dec) {
                    void *fr = NULL, *fc2 = NULL;
                    BYTE dst2x2[16];
                    memset(dst2x2, 0, sizeof(dst2x2));
                    UINT rw = 0, rh = 0;
                    HRESULT vhr = E_FAIL;
                    if (SUCCEEDED(COM_FN(fn_DecGetFrame, dec, 13)(dec, 0, &fr)) && fr) {
                        COM_FN(fn_SrcGetSize, fr, 3)(fr, &rw, &rh);
                        if (SUCCEEDED(COM_FN(fn_WICCreateObj, fac, 10)(fac, &fc2)) && fc2 &&
                            SUCCEEDED(COM_FN(fn_FCInit, fc2, 8)(fc2, fr, &SW_WIC_FMT_32BGRA, 0, NULL, 0.0, 0))) {
                            vhr = COM_FN(fn_SrcCopyPx, fc2, 7)(fc2, NULL, 8u, 16u, dst2x2);
                        }
                    }
                    int rgb_ok = 1;
                    for (int p = 0; p < 4; p++) {
                        if (dst2x2[p*4+0] != src2x2[p*4+0] || dst2x2[p*4+1] != src2x2[p*4+1] || dst2x2[p*4+2] != src2x2[p*4+2])
                            rgb_ok = 0;
                    }
                    emit_hr(k6, vhr, E("w=%u;h=%u;rgb_ok=%d", rw, rh, rgb_ok));
                    safe_release(&fc2);
                    safe_release(&fr);
                    safe_release(&dec);
                } else {
                    emit_skip(k6, "no_dec");
                }
                safe_release(&istm);
            } else {
                emit_skip(k2, "no_enc"); emit_skip(k3, "no_enc"); emit_skip(k4, "no_enc");
                emit_skip(k5, "no_enc"); emit_skip(k6, "no_enc");
            }
            safe_release(&enc);
        }
    } else {
        static const char *const sk[] = {
            "wic.stm.create_null", "wic.stm.create", "wic.stm.mem_null", "wic.stm.mem_bmp", "wic.stm.reinit",
            "wic.dec.bmp_from_stm", "wic.dec.bmp_cfmt", "wic.dec.bmp_count", "wic.dec.bmp_fr0", "wic.dec.bmp_fr1",
            "wic.dec.bmp_size", "wic.dec.bmp_copy", "wic.dec.png_from_stm", "wic.dec.png_cfmt", "wic.dec.png_count",
            "wic.dec.png_fr0", "wic.dec.png_size", "wic.dec.png_px", "wic.dec.trunc_png", "wic.dec.garbage",
            "wic.dec.null_stm", "wic.dec.null_out", "wic.enc.bad_fmt", "wic.enc.null_out",
            "wic.enc.png.create", "wic.enc.png.init", "wic.enc.png.frame_commit", "wic.enc.png.commit",
            "wic.enc.png.rt_decode", "wic.enc.png.rt_verify",
            "wic.enc.bmp.create", "wic.enc.bmp.init", "wic.enc.bmp.frame_commit", "wic.enc.bmp.commit",
            "wic.enc.bmp.rt_decode", "wic.enc.bmp.rt_verify"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_fac");
    }

    safe_release(&bmp);
    safe_release(&fac);
}

/* =========================================================================
 * Section 3: Media Foundation (mfplat.dll)
 * ========================================================================= */
static void probe_mf(void)
{
    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateAttr)(void **, UINT32);
    typedef HRESULT (WINAPI *fn_MFCreateMT)(void **);
    typedef HRESULT (WINAPI *fn_MFCreateBuf)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFCreateSample)(void **);
    /* IMFAttributes slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetType)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ACmpItem)(void *, const GUID *, const SW_PROPVARIANT *, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ACmp)(void *, void *, UINT32, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetU32)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetU64)(void *, const GUID *, UINT64 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetDbl)(void *, const GUID *, double *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetGuid)(void *, const GUID *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetStrLen)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetStr)(void *, const GUID *, WCHAR *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetAllocStr)(void *, const GUID *, WCHAR **, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetBlobSz)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetAllocBlob)(void *, const GUID *, UINT8 **, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetUnk)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ADel)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AVoid)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetU32)(void *, const GUID *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetU64)(void *, const GUID *, UINT64);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetDbl)(void *, const GUID *, double);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetGuid)(void *, const GUID *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetStr)(void *, const GUID *, const WCHAR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetBlob)(void *, const GUID *, const UINT8 *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ASetUnk)(void *, const GUID *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AGetCount)(void *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ACopyAll)(void *, void *);
    /* IMFMediaType slots (33..35) */
    typedef HRESULT (STDMETHODCALLTYPE *fn_MTGetMajor)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MTIsComp)(void *, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MTIsEq)(void *, void *, DWORD *);
    /* IMFMediaBuffer slots (3..7) */
    typedef HRESULT (STDMETHODCALLTYPE *fn_BufLock)(void *, BYTE **, DWORD *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_BufUnlock)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_BufGetLen)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_BufSetLen)(void *, DWORD);
    /* IMFSample slots (33..46) */
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpGetDword)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpSetDword)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpGetI64)(void *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpSetI64)(void *, LONGLONG);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpGetBuf)(void *, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpConv)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpAddBuf)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SmpVoid)(void *);

    fn_MFStartup      pStartup  = (fn_MFStartup)gpa("mfplat.dll", "MFStartup");
    fn_MFShutdown     pShutdown = (fn_MFShutdown)gpa("mfplat.dll", "MFShutdown");
    fn_MFCreateAttr   pCrAttr   = (fn_MFCreateAttr)gpa("mfplat.dll", "MFCreateAttributes");
    fn_MFCreateMT     pCrMT     = (fn_MFCreateMT)gpa("mfplat.dll", "MFCreateMediaType");
    fn_MFCreateBuf    pCrBuf    = (fn_MFCreateBuf)gpa("mfplat.dll", "MFCreateMemoryBuffer");
    fn_MFCreateSample pCrSmp    = (fn_MFCreateSample)gpa("mfplat.dll", "MFCreateSample");

    const ULONG mf_ver = (2u << 16) | 0x0070u; /* MF_VERSION = 0x00020070 */
    int mf_started = 0;

    /* 3a. MFStartup / MFShutdown */
    if (pStartup && pShutdown) {
        PROBE_TRY("mf.startup.ver0", {
            HRESULT hr = pStartup(0u, 1u);
            emit_hr(_pk, hr, "-");
            if (SUCCEEDED(hr)) pShutdown();
        });
        PROBE_TRY("mf.startup.bad_maj0", {
            HRESULT hr = pStartup(0x00000070u, 1u);
            emit_hr(_pk, hr, "-");
            if (SUCCEEDED(hr)) pShutdown();
        });
        PROBE_TRY("mf.startup.bad_maj9", {
            HRESULT hr = pStartup(0x00090070u, 1u);
            emit_hr(_pk, hr, "-");
            if (SUCCEEDED(hr)) pShutdown();
        });
        PROBE_TRY("mf.startup.nosock", {
            HRESULT hr = pStartup(mf_ver, 1u /*MFSTARTUP_NOSOCKET*/);
            if (SUCCEEDED(hr)) mf_started = 1;
            emit_hr(_pk, hr, "-");
        });
        PROBE_TRY("mf.startup.lite_nest", {
            HRESULT hr = pStartup(mf_ver, 1u);
            emit_hr(_pk, hr, "-");
            if (SUCCEEDED(hr)) pShutdown();
        });
        PROBE_TRY("mf.startup.full_nest", {
            HRESULT hr = pStartup(mf_ver, 0u /*MFSTARTUP_FULL*/);
            emit_hr(_pk, hr, "-");
            if (SUCCEEDED(hr)) pShutdown();
        });
    } else {
        static const char *const sk[] = {
            "mf.startup.ver0", "mf.startup.bad_maj0", "mf.startup.bad_maj9",
            "mf.startup.nosock", "mf.startup.lite_nest", "mf.startup.full_nest"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_mfplat");
    }

    /* 3b. MFCreateAttributes + IMFAttributes full CRUD matrix */
    void *attr = NULL, *attr2 = NULL, *tmp = NULL;
    if (pCrAttr) {
        CALL_HR("mf.attr.create_0",    pCrAttr(&tmp, 0),  E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("mf.attr.create_4",    pCrAttr(&attr, 4), E("nn=%d", attr != NULL));
        CALL_HR("mf.attr.create_16",   pCrAttr(&attr2, 16), E("nn=%d", attr2 != NULL));
        CALL_HR("mf.attr.create_null", pCrAttr(NULL, 4),  "-");
    } else {
        emit_skip("mf.attr.create_0", "no_mf"); emit_skip("mf.attr.create_4", "no_mf");
        emit_skip("mf.attr.create_16", "no_mf"); emit_skip("mf.attr.create_null", "no_mf");
    }

    static const GUID K_U32   = { 0x10000001, 0, 0, { 1,0,0,0,0,0,0,1 } };
    static const GUID K_U64   = { 0x10000002, 0, 0, { 1,0,0,0,0,0,0,2 } };
    static const GUID K_DBL   = { 0x10000003, 0, 0, { 1,0,0,0,0,0,0,3 } };
    static const GUID K_GUID  = { 0x10000004, 0, 0, { 1,0,0,0,0,0,0,4 } };
    static const GUID K_STR   = { 0x10000005, 0, 0, { 1,0,0,0,0,0,0,5 } };
    static const GUID K_ESTR  = { 0x10000006, 0, 0, { 1,0,0,0,0,0,0,6 } };
    static const GUID K_BLOB  = { 0x10000007, 0, 0, { 1,0,0,0,0,0,0,7 } };
    static const GUID K_UNK   = { 0x10000008, 0, 0, { 1,0,0,0,0,0,0,8 } };
    static const GUID K_UNKN  = { 0x10000009, 0, 0, { 1,0,0,0,0,0,0,9 } };
    static const GUID K_SUB   = { 0x1000000a, 0, 0, { 1,0,0,0,0,0,0,10 } };
    static const GUID K_MISS  = { 0x10000099, 0, 0, { 9,9,9,9,9,9,9,9 } };

    if (attr && attr2) {
        UINT32 cnt = 99, u32 = 0, ty = 0, slen = 0, blen = 0;
        UINT64 u64 = 0;
        double dbl = 0.0;
        GUID gv = SW_GUID_NULL;
        WCHAR sbuf[32];
        UINT8 bbuf[16];
        const UINT8 bsrc[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34 };

        CALL_HR("mf.attr.count0",      COM_FN(fn_AGetCount, attr, 30)(attr, &cnt), E("cnt=%u", cnt));

        /* UINT32 */
        CALL_HR("mf.attr.u32.set",     COM_FN(fn_ASetU32, attr, 21)(attr, &K_U32, 0x12345678u), "-");
        CALL_HR("mf.attr.u32.get",     COM_FN(fn_AGetU32, attr, 7)(attr, &K_U32, &u32), E("v=0x%08x", u32));
        CALL_HR("mf.attr.u32.type",    COM_FN(fn_AGetType, attr, 4)(attr, &K_U32, &ty), E("ty=%u", ty));
        CALL_HR("mf.attr.u32.miss",    COM_FN(fn_AGetU32, attr, 7)(attr, &K_MISS, &u32), "-");
        CALL_HR("mf.attr.u32.as_u64",  COM_FN(fn_AGetU64, attr, 8)(attr, &K_U32, &u64), "-");
        CALL_HR("mf.attr.u32.as_dbl",  COM_FN(fn_AGetDbl, attr, 9)(attr, &K_U32, &dbl), "-");
        CALL_HR("mf.attr.u32.as_guid", COM_FN(fn_AGetGuid, attr, 10)(attr, &K_U32, &gv), "-");
        CALL_HR("mf.attr.u32.as_slen", COM_FN(fn_AGetStrLen, attr, 11)(attr, &K_U32, &slen), "-");
        CALL_HR("mf.attr.u32.as_bsz",  COM_FN(fn_AGetBlobSz, attr, 14)(attr, &K_U32, &blen), "-");
        CALL_HR("mf.attr.u32.as_unk",  COM_FN(fn_AGetUnk, attr, 17)(attr, &K_U32, &SW_IID_IUnknown, &tmp), "-");

        /* UINT64 */
        CALL_HR("mf.attr.u64.set",     COM_FN(fn_ASetU64, attr, 22)(attr, &K_U64, 0x1122334455667788ULL), "-");
        CALL_HR("mf.attr.u64.get",     COM_FN(fn_AGetU64, attr, 8)(attr, &K_U64, &u64), E("v=0x%016llx", (unsigned long long)u64));
        CALL_HR("mf.attr.u64.type",    COM_FN(fn_AGetType, attr, 4)(attr, &K_U64, &ty), E("ty=%u", ty));
        CALL_HR("mf.attr.u64.miss",    COM_FN(fn_AGetU64, attr, 8)(attr, &K_MISS, &u64), "-");
        CALL_HR("mf.attr.u64.as_u32",  COM_FN(fn_AGetU32, attr, 7)(attr, &K_U64, &u32), "-");

        /* Double */
        CALL_HR("mf.attr.dbl.set",     COM_FN(fn_ASetDbl, attr, 23)(attr, &K_DBL, 3.25), "-");
        CALL_HR("mf.attr.dbl.get",     COM_FN(fn_AGetDbl, attr, 9)(attr, &K_DBL, &dbl), E("eq=%d", dbl == 3.25));
        CALL_HR("mf.attr.dbl.type",    COM_FN(fn_AGetType, attr, 4)(attr, &K_DBL, &ty), E("ty=%u", ty));
        CALL_HR("mf.attr.dbl.miss",    COM_FN(fn_AGetDbl, attr, 9)(attr, &K_MISS, &dbl), "-");
        CALL_HR("mf.attr.dbl.as_u32",  COM_FN(fn_AGetU32, attr, 7)(attr, &K_DBL, &u32), "-");

        /* GUID */
        CALL_HR("mf.attr.guid.set",    COM_FN(fn_ASetGuid, attr, 24)(attr, &K_GUID, &SW_MFMediaType_Video), "-");
        CALL_HR("mf.attr.guid.get",    COM_FN(fn_AGetGuid, attr, 10)(attr, &K_GUID, &gv), E("eq=%d", guid_eq(&gv, &SW_MFMediaType_Video)));
        CALL_HR("mf.attr.guid.type",   COM_FN(fn_AGetType, attr, 4)(attr, &K_GUID, &ty), E("ty=%u", ty));
        CALL_HR("mf.attr.guid.miss",   COM_FN(fn_AGetGuid, attr, 10)(attr, &K_MISS, &gv), "-");
        CALL_HR("mf.attr.guid.as_u32", COM_FN(fn_AGetU32, attr, 7)(attr, &K_GUID, &u32), "-");

        /* String */
        CALL_HR("mf.attr.str.set",     COM_FN(fn_ASetStr, attr, 25)(attr, &K_STR, L"HelloMF"), "-");
        CALL_HR("mf.attr.str.set_emp", COM_FN(fn_ASetStr, attr, 25)(attr, &K_ESTR, L""), "-");
        CALL_HR("mf.attr.str.len",     COM_FN(fn_AGetStrLen, attr, 11)(attr, &K_STR, &slen), E("len=%u", slen));
        CALL_HR("mf.attr.str.len_emp", COM_FN(fn_AGetStrLen, attr, 11)(attr, &K_ESTR, &slen), E("len=%u", slen));
        CALL_HR("mf.attr.str.len_miss",COM_FN(fn_AGetStrLen, attr, 11)(attr, &K_MISS, &slen), "-");
        CALL_HR("mf.attr.str.type",    COM_FN(fn_AGetType, attr, 4)(attr, &K_STR, &ty), E("ty=%u", ty));

        memset(sbuf, 0, sizeof(sbuf)); slen = 99;
        CALL_HR("mf.attr.str.get_ok",  COM_FN(fn_AGetStr, attr, 12)(attr, &K_STR, sbuf, 32, &slen),
                E("len=%u;eq=%d", slen, wcscmp(sbuf, L"HelloMF") == 0));
        memset(sbuf, 0, sizeof(sbuf)); slen = 99;
        CALL_HR("mf.attr.str.get_exact",COM_FN(fn_AGetStr, attr, 12)(attr, &K_STR, sbuf, 8, &slen),
                E("len=%u;eq=%d", slen, wcscmp(sbuf, L"HelloMF") == 0));
        slen = 99;
        CALL_HR("mf.attr.str.get_short7",COM_FN(fn_AGetStr, attr, 12)(attr, &K_STR, sbuf, 7, &slen), E("len=%u", slen));
        slen = 99;
        CALL_HR("mf.attr.str.get_short1",COM_FN(fn_AGetStr, attr, 12)(attr, &K_STR, sbuf, 1, &slen), E("len=%u", slen));
        CALL_HR("mf.attr.str.get_zero",  COM_FN(fn_AGetStr, attr, 12)(attr, &K_STR, sbuf, 0, &slen), "-");
        CALL_HR("mf.attr.str.get_miss",  COM_FN(fn_AGetStr, attr, 12)(attr, &K_MISS, sbuf, 32, &slen), "-");

        WCHAR *astr = NULL; slen = 99;
        CALL_HR("mf.attr.str.alloc_ok", COM_FN(fn_AGetAllocStr, attr, 13)(attr, &K_STR, &astr, &slen),
                E("nn=%d;len=%u;eq=%d", astr != NULL, slen, (astr && wcscmp(astr, L"HelloMF") == 0) ? 1 : 0));
        if (astr && g_pCoTaskMemFree) g_pCoTaskMemFree(astr);
        astr = NULL; slen = 99;
        CALL_HR("mf.attr.str.alloc_miss", COM_FN(fn_AGetAllocStr, attr, 13)(attr, &K_MISS, &astr, &slen), E("nn=%d", astr != NULL));
        CALL_HR("mf.attr.str.alloc_type", COM_FN(fn_AGetAllocStr, attr, 13)(attr, &K_U32, &astr, &slen), "-");

        /* Blob */
        CALL_HR("mf.attr.blob.set",     COM_FN(fn_ASetBlob, attr, 26)(attr, &K_BLOB, bsrc, 6), "-");
        CALL_HR("mf.attr.blob.sz",      COM_FN(fn_AGetBlobSz, attr, 14)(attr, &K_BLOB, &blen), E("sz=%u", blen));
        CALL_HR("mf.attr.blob.sz_miss", COM_FN(fn_AGetBlobSz, attr, 14)(attr, &K_MISS, &blen), "-");
        CALL_HR("mf.attr.blob.type",    COM_FN(fn_AGetType, attr, 4)(attr, &K_BLOB, &ty), E("ty=%u", ty));
        memset(bbuf, 0, sizeof(bbuf)); blen = 99;
        CALL_HR("mf.attr.blob.get_ok",  COM_FN(fn_AGetBlob, attr, 15)(attr, &K_BLOB, bbuf, 16, &blen),
                E("sz=%u;eq=%d", blen, memcmp(bbuf, bsrc, 6) == 0));
        CALL_HR("mf.attr.blob.get_exact",COM_FN(fn_AGetBlob, attr, 15)(attr, &K_BLOB, bbuf, 6, &blen), E("sz=%u", blen));
        CALL_HR("mf.attr.blob.get_small",COM_FN(fn_AGetBlob, attr, 15)(attr, &K_BLOB, bbuf, 3, &blen), "-");
        CALL_HR("mf.attr.blob.get_zero", COM_FN(fn_AGetBlob, attr, 15)(attr, &K_BLOB, bbuf, 0, &blen), "-");
        CALL_HR("mf.attr.blob.get_miss", COM_FN(fn_AGetBlob, attr, 15)(attr, &K_MISS, bbuf, 16, &blen), "-");

        UINT8 *ablob = NULL; blen = 99;
        CALL_HR("mf.attr.blob.alloc_ok", COM_FN(fn_AGetAllocBlob, attr, 16)(attr, &K_BLOB, &ablob, &blen),
                E("nn=%d;sz=%u;eq=%d", ablob != NULL, blen, (ablob && memcmp(ablob, bsrc, 6) == 0) ? 1 : 0));
        if (ablob && g_pCoTaskMemFree) g_pCoTaskMemFree(ablob);
        ablob = NULL;
        CALL_HR("mf.attr.blob.alloc_miss", COM_FN(fn_AGetAllocBlob, attr, 16)(attr, &K_MISS, &ablob, &blen), "-");

        /* Unknown */
        CALL_HR("mf.attr.unk.set",      COM_FN(fn_ASetUnk, attr, 27)(attr, &K_UNK, attr2), "-");
        CALL_HR("mf.attr.unk.type",     COM_FN(fn_AGetType, attr, 4)(attr, &K_UNK, &ty), E("ty=%u", ty));
        tmp = NULL;
        CALL_HR("mf.attr.unk.get_iunk", COM_FN(fn_AGetUnk, attr, 17)(attr, &K_UNK, &SW_IID_IUnknown, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("mf.attr.unk.get_attr", COM_FN(fn_AGetUnk, attr, 17)(attr, &K_UNK, &SW_IID_IMFAttributes, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("mf.attr.unk.get_bogus",COM_FN(fn_AGetUnk, attr, 17)(attr, &K_UNK, &SW_GUID_BOGUS, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("mf.attr.unk.get_miss", COM_FN(fn_AGetUnk, attr, 17)(attr, &K_MISS, &SW_IID_IUnknown, &tmp), "-");
        CALL_HR("mf.attr.unk.set_null", COM_FN(fn_ASetUnk, attr, 27)(attr, &K_UNKN, NULL), "-");

        CALL_HR("mf.attr.count_full",   COM_FN(fn_AGetCount, attr, 30)(attr, &cnt), E("cnt=%u", cnt));

        /* CompareItem */
        SW_PROPVARIANT pv;
        BOOL bres = -1;
        memset(&pv, 0, sizeof(pv)); pv.vt = 19 /*VT_UI4*/; pv.u.ulVal = 0x12345678u;
        CALL_HR("mf.attr.cmpitem.eq",   COM_FN(fn_ACmpItem, attr, 5)(attr, &K_U32, &pv, &bres), E("res=%d", tri_bool(bres)));
        pv.u.ulVal = 0x99999999u; bres = -1;
        CALL_HR("mf.attr.cmpitem.neq",  COM_FN(fn_ACmpItem, attr, 5)(attr, &K_U32, &pv, &bres), E("res=%d", tri_bool(bres)));
        pv.vt = 21 /*VT_UI8*/; bres = -1;
        CALL_HR("mf.attr.cmpitem.type", COM_FN(fn_ACmpItem, attr, 5)(attr, &K_U32, &pv, &bres), E("res=%d", tri_bool(bres)));
        bres = -1;
        CALL_HR("mf.attr.cmpitem.miss", COM_FN(fn_ACmpItem, attr, 5)(attr, &K_MISS, &pv, &bres), E("res=%d", tri_bool(bres)));

        /* CopyAllItems & Compare matrix */
        CALL_HR("mf.attr.copyall_ok",   COM_FN(fn_ACopyAll, attr, 32)(attr, attr2), "-");
        CALL_HR("mf.attr.count_copy",   COM_FN(fn_AGetCount, attr2, 30)(attr2, &cnt), E("cnt=%u", cnt));

        for (UINT32 mt = 0; mt <= 4; mt++) {
            char ck[48];
            snprintf(ck, sizeof(ck), "mf.attr.cmp_eq.m%u", mt);
            bres = -1;
            CALL_HR(ck, COM_FN(fn_ACmp, attr, 6)(attr, attr2, mt, &bres), E("res=%d", tri_bool(bres)));
        }
        /* Add a distinct key to attr2 so attr is a strict subset of attr2 */
        COM_FN(fn_ASetU32, attr2, 21)(attr2, &K_SUB, 42u);
        for (UINT32 mt = 0; mt <= 4; mt++) {
            char ck[48];
            snprintf(ck, sizeof(ck), "mf.attr.cmp_sub.m%u", mt);
            bres = -1;
            CALL_HR(ck, COM_FN(fn_ACmp, attr, 6)(attr, attr2, mt, &bres), E("res=%d", tri_bool(bres)));
        }
        CALL_HR("mf.attr.cmp.bad_type", COM_FN(fn_ACmp, attr, 6)(attr, attr2, 99u, &bres), "-");

        /* Run all NULL-out/NULL-arg probes on a read-only snapshot (and disposable stores for Set*)
           so an AV caught by SEH inside mfplat.dll cannot leak an SRWLOCK on attr/attr2. */
        void *an = NULL, *an2 = NULL, *aw1 = NULL, *aw2 = NULL;
        pCrAttr(&an, 16);
        if (an) COM_FN(fn_ACopyAll, attr, 32)(attr, an);
        pCrAttr(&an2, 4);
        pCrAttr(&aw1, 4);
        pCrAttr(&aw2, 4);
        CALL_HR("mf.attr.count_null",     COM_FN(fn_AGetCount, an, 30)(an, NULL), "-");
        CALL_HR("mf.attr.u32.null",       COM_FN(fn_AGetU32, an, 7)(an, &K_U32, NULL), "-");
        CALL_HR("mf.attr.u64.null",       COM_FN(fn_AGetU64, an, 8)(an, &K_U64, NULL), "-");
        CALL_HR("mf.attr.dbl.null",       COM_FN(fn_AGetDbl, an, 9)(an, &K_DBL, NULL), "-");
        CALL_HR("mf.attr.guid.null",      COM_FN(fn_AGetGuid, an, 10)(an, &K_GUID, NULL), "-");
        CALL_HR("mf.attr.str.len_null",   COM_FN(fn_AGetStrLen, an, 11)(an, &K_STR, NULL), "-");
        CALL_HR("mf.attr.str.get_null",   COM_FN(fn_AGetStr, an, 12)(an, &K_STR, NULL, 32, &slen), "-");
        CALL_HR("mf.attr.str.alloc_null", COM_FN(fn_AGetAllocStr, an, 13)(an, &K_STR, NULL, &slen), "-");
        CALL_HR("mf.attr.blob.sz_null",   COM_FN(fn_AGetBlobSz, an, 14)(an, &K_BLOB, NULL), "-");
        CALL_HR("mf.attr.blob.get_null",  COM_FN(fn_AGetBlob, an, 15)(an, &K_BLOB, NULL, 16, &blen), "-");
        CALL_HR("mf.attr.unk.get_null",   COM_FN(fn_AGetUnk, an, 17)(an, &K_UNK, &SW_IID_IUnknown, NULL), "-");
        CALL_HR("mf.attr.cmpitem.null",   COM_FN(fn_ACmpItem, an, 5)(an, &K_U32, &pv, NULL), "-");
        CALL_HR("mf.attr.copyall_null",   COM_FN(fn_ACopyAll, an, 32)(an, NULL), "-");
        CALL_HR("mf.attr.cmp.null_th",    COM_FN(fn_ACmp, an, 6)(an, NULL, 2u, &bres), "-");
        CALL_HR("mf.attr.cmp.null_res",   COM_FN(fn_ACmp, an, 6)(an, an2, 2u, NULL), "-");
        CALL_HR("mf.attr.str.set_null",   COM_FN(fn_ASetStr, aw1, 25)(aw1, &K_MISS, NULL), "-");
        CALL_HR("mf.attr.blob.set_null",  COM_FN(fn_ASetBlob, aw2, 26)(aw2, &K_MISS, NULL, 4), "-");
        safe_release(&aw2);
        safe_release(&aw1);
        safe_release(&an2);
        safe_release(&an);

        /* LockStore / UnlockStore / DeleteItem / DeleteAllItems */
        CALL_HR("mf.attr.lock",     COM_FN(fn_AVoid, attr, 28)(attr), "-");
        CALL_HR("mf.attr.unlock",   COM_FN(fn_AVoid, attr, 29)(attr), "-");
        CALL_HR("mf.attr.del_u32",  COM_FN(fn_ADel, attr, 19)(attr, &K_U32), "-");
        CALL_HR("mf.attr.del_miss", COM_FN(fn_ADel, attr, 19)(attr, &K_MISS), "-");
        CALL_HR("mf.attr.get_after_del", COM_FN(fn_AGetU32, attr, 7)(attr, &K_U32, &u32), "-");
        CALL_HR("mf.attr.delall",   COM_FN(fn_AVoid, attr, 20)(attr), "-");
        CALL_HR("mf.attr.count_after_delall", COM_FN(fn_AGetCount, attr, 30)(attr, &cnt), E("cnt=%u", cnt));
    } else {
        static const char *const sk[] = {
            "mf.attr.count0", "mf.attr.count_null",
            "mf.attr.u32.set", "mf.attr.u32.get", "mf.attr.u32.type", "mf.attr.u32.miss", "mf.attr.u32.null",
            "mf.attr.u32.as_u64", "mf.attr.u32.as_dbl", "mf.attr.u32.as_guid", "mf.attr.u32.as_slen",
            "mf.attr.u32.as_bsz", "mf.attr.u32.as_unk",
            "mf.attr.u64.set", "mf.attr.u64.get", "mf.attr.u64.type", "mf.attr.u64.miss", "mf.attr.u64.as_u32", "mf.attr.u64.null",
            "mf.attr.dbl.set", "mf.attr.dbl.get", "mf.attr.dbl.type", "mf.attr.dbl.miss", "mf.attr.dbl.as_u32", "mf.attr.dbl.null",
            "mf.attr.guid.set", "mf.attr.guid.get", "mf.attr.guid.type", "mf.attr.guid.miss", "mf.attr.guid.as_u32", "mf.attr.guid.null",
            "mf.attr.str.set", "mf.attr.str.set_emp", "mf.attr.str.set_null", "mf.attr.str.len", "mf.attr.str.len_emp",
            "mf.attr.str.len_miss", "mf.attr.str.len_null", "mf.attr.str.type", "mf.attr.str.get_ok", "mf.attr.str.get_exact",
            "mf.attr.str.get_short7", "mf.attr.str.get_short1", "mf.attr.str.get_zero", "mf.attr.str.get_null",
            "mf.attr.str.get_miss", "mf.attr.str.alloc_ok", "mf.attr.str.alloc_miss", "mf.attr.str.alloc_type", "mf.attr.str.alloc_null",
            "mf.attr.blob.set", "mf.attr.blob.set_null", "mf.attr.blob.sz", "mf.attr.blob.sz_miss", "mf.attr.blob.sz_null",
            "mf.attr.blob.type", "mf.attr.blob.get_ok", "mf.attr.blob.get_exact", "mf.attr.blob.get_small", "mf.attr.blob.get_zero",
            "mf.attr.blob.get_null", "mf.attr.blob.get_miss", "mf.attr.blob.alloc_ok", "mf.attr.blob.alloc_miss",
            "mf.attr.unk.set", "mf.attr.unk.type", "mf.attr.unk.get_iunk", "mf.attr.unk.get_attr", "mf.attr.unk.get_bogus",
            "mf.attr.unk.get_miss", "mf.attr.unk.get_null", "mf.attr.unk.set_null", "mf.attr.count_full",
            "mf.attr.cmpitem.eq", "mf.attr.cmpitem.neq", "mf.attr.cmpitem.type", "mf.attr.cmpitem.miss", "mf.attr.cmpitem.null",
            "mf.attr.copyall_ok", "mf.attr.copyall_null", "mf.attr.count_copy",
            "mf.attr.cmp_eq.m0", "mf.attr.cmp_eq.m1", "mf.attr.cmp_eq.m2", "mf.attr.cmp_eq.m3", "mf.attr.cmp_eq.m4",
            "mf.attr.cmp_sub.m0", "mf.attr.cmp_sub.m1", "mf.attr.cmp_sub.m2", "mf.attr.cmp_sub.m3", "mf.attr.cmp_sub.m4",
            "mf.attr.cmp.bad_type", "mf.attr.cmp.null_th", "mf.attr.cmp.null_res",
            "mf.attr.lock", "mf.attr.unlock", "mf.attr.del_u32", "mf.attr.del_miss",
            "mf.attr.get_after_del", "mf.attr.delall", "mf.attr.count_after_delall"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_attr");
    }
    if (attr2) COM_FN(fn_AVoid, attr2, 20)(attr2); /* break K_UNK self-cycle from CopyAllItems */
    safe_release(&attr2);
    safe_release(&attr);

    /* 3c. MFCreateMediaType */
    void *mt1 = NULL, *mt2 = NULL;
    if (pCrMT) {
        CALL_HR("mf.mt.create",      pCrMT(&mt1), E("nn=%d", mt1 != NULL));
        CALL_HR("mf.mt.create_null", pCrMT(NULL), "-");
        pCrMT(&mt2);
    } else {
        emit_skip("mf.mt.create", "no_mf");
        emit_skip("mf.mt.create_null", "no_mf");
    }

    if (mt1 && mt2) {
        GUID maj = SW_GUID_NULL;
        BOOL comp = -1;
        DWORD eqf = 0;

        CALL_HR("mf.mt.major_unset", COM_FN(fn_MTGetMajor, mt1, 33)(mt1, &maj), "-");
        COM_FN(fn_ASetGuid, mt1, 24)(mt1, &SW_MF_MT_MAJOR_TYPE, &SW_MFMediaType_Audio);
        CALL_HR("mf.mt.major_audio", COM_FN(fn_MTGetMajor, mt1, 33)(mt1, &maj), E("eq=%d", guid_eq(&maj, &SW_MFMediaType_Audio)));
        COM_FN(fn_ASetGuid, mt1, 24)(mt1, &SW_MF_MT_SUBTYPE, &SW_MFAudioFormat_PCM);
        CALL_HR("mf.mt.comp_pcm",    COM_FN(fn_MTIsComp, mt1, 34)(mt1, &comp), E("comp=%d", tri_bool(comp)));
        COM_FN(fn_ASetGuid, mt1, 24)(mt1, &SW_MF_MT_SUBTYPE, &SW_MFAudioFormat_AAC);
        comp = -1;
        CALL_HR("mf.mt.comp_aac",    COM_FN(fn_MTIsComp, mt1, 34)(mt1, &comp), E("comp=%d", tri_bool(comp)));

        COM_FN(fn_ASetGuid, mt1, 24)(mt1, &SW_MF_MT_MAJOR_TYPE, &SW_MFMediaType_Video);
        COM_FN(fn_ASetGuid, mt1, 24)(mt1, &SW_MF_MT_SUBTYPE, &SW_MFVideoFormat_NV12);
        comp = -1;
        CALL_HR("mf.mt.comp_nv12",   COM_FN(fn_MTIsComp, mt1, 34)(mt1, &comp), E("comp=%d", tri_bool(comp)));
        COM_FN(fn_ASetGuid, mt2, 24)(mt2, &SW_MF_MT_MAJOR_TYPE, &SW_MFMediaType_Video);
        COM_FN(fn_ASetGuid, mt2, 24)(mt2, &SW_MF_MT_SUBTYPE, &SW_MFVideoFormat_NV12);
        CALL_HR("mf.mt.iseq_same",   COM_FN(fn_MTIsEq, mt1, 35)(mt1, mt2, &eqf), E("f=0x%x", (unsigned)eqf));
        COM_FN(fn_ASetGuid, mt2, 24)(mt2, &SW_MF_MT_SUBTYPE, &SW_MFVideoFormat_H264);
        eqf = 0;
        CALL_HR("mf.mt.iseq_diffsub",COM_FN(fn_MTIsEq, mt1, 35)(mt1, mt2, &eqf), E("f=0x%x", (unsigned)eqf));
        COM_FN(fn_ASetGuid, mt2, 24)(mt2, &SW_MF_MT_MAJOR_TYPE, &SW_MFMediaType_Audio);
        eqf = 0;
        CALL_HR("mf.mt.iseq_diffmaj",COM_FN(fn_MTIsEq, mt1, 35)(mt1, mt2, &eqf), E("f=0x%x", (unsigned)eqf));
        CALL_HR("mf.mt.iseq_null_mt",COM_FN(fn_MTIsEq, mt1, 35)(mt1, NULL, &eqf), "-");
        tmp = NULL;
        CALL_HR("mf.mt.qi_attr",     COM_FN(fn_QI, mt1, 0)(mt1, &SW_IID_IMFAttributes, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("mf.mt.qi_mt",       COM_FN(fn_QI, mt1, 0)(mt1, &SW_IID_IMFMediaType, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        /* Run NULL-out probes after all mt1 writes so a caught AV cannot leak mt1's SRWLOCK */
        CALL_HR("mf.mt.major_null",  COM_FN(fn_MTGetMajor, mt1, 33)(mt1, NULL), "-");
        CALL_HR("mf.mt.comp_null",   COM_FN(fn_MTIsComp, mt1, 34)(mt1, NULL), "-");
        CALL_HR("mf.mt.iseq_null_f", COM_FN(fn_MTIsEq, mt1, 35)(mt1, mt2, NULL), "-");
    } else {
        static const char *const sk[] = {
            "mf.mt.major_unset", "mf.mt.major_null", "mf.mt.major_audio", "mf.mt.comp_pcm",
            "mf.mt.comp_null", "mf.mt.comp_aac", "mf.mt.comp_nv12", "mf.mt.iseq_same",
            "mf.mt.iseq_diffsub", "mf.mt.iseq_diffmaj", "mf.mt.iseq_null_mt", "mf.mt.iseq_null_f",
            "mf.mt.qi_attr", "mf.mt.qi_mt"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_mt");
    }
    safe_release(&mt2);
    safe_release(&mt1);

    /* 3d. MFCreateMemoryBuffer */
    void *b0 = NULL, *b16 = NULL, *b4k = NULL;
    if (pCrBuf) {
        CALL_HR("mf.buf.create_0",    pCrBuf(0, &b0),     E("nn=%d", b0 != NULL));
        CALL_HR("mf.buf.create_16",   pCrBuf(16, &b16),   E("nn=%d", b16 != NULL));
        CALL_HR("mf.buf.create_4096", pCrBuf(4096, &b4k), E("nn=%d", b4k != NULL));
        CALL_HR("mf.buf.create_null", pCrBuf(64, NULL),   "-");
    } else {
        emit_skip("mf.buf.create_0", "no_mf"); emit_skip("mf.buf.create_16", "no_mf");
        emit_skip("mf.buf.create_4096", "no_mf"); emit_skip("mf.buf.create_null", "no_mf");
    }

    if (b4k) {
        DWORD mx = 99, cur = 99;
        BYTE *bp = NULL;
        CALL_HR("mf.buf.max",          COM_FN(fn_BufGetLen, b4k, 7)(b4k, &mx), E("max=%lu", (unsigned long)mx));
        CALL_HR("mf.buf.cur0",         COM_FN(fn_BufGetLen, b4k, 5)(b4k, &cur), E("cur=%lu", (unsigned long)cur));
        CALL_HR("mf.buf.setcur_100",   COM_FN(fn_BufSetLen, b4k, 6)(b4k, 100), "-");
        CALL_HR("mf.buf.cur_100",      COM_FN(fn_BufGetLen, b4k, 5)(b4k, &cur), E("cur=%lu", (unsigned long)cur));
        CALL_HR("mf.buf.setcur_4096",  COM_FN(fn_BufSetLen, b4k, 6)(b4k, 4096), "-");
        CALL_HR("mf.buf.setcur_4097",  COM_FN(fn_BufSetLen, b4k, 6)(b4k, 4097), "-");
        CALL_HR("mf.buf.setcur_maxu32",COM_FN(fn_BufSetLen, b4k, 6)(b4k, 0xFFFFFFFFu), "-");
        COM_FN(fn_BufSetLen, b4k, 6)(b4k, 16);

        CALL_HR("mf.buf.lock_full",    COM_FN(fn_BufLock, b4k, 3)(b4k, &bp, &mx, &cur),
                E("nn=%d;max=%lu;cur=%lu", bp != NULL, (unsigned long)mx, (unsigned long)cur));
        if (bp) memcpy(bp, "SWEEP12_MF_DATA!", 16);
        CALL_HR("mf.buf.unlock1",      COM_FN(fn_BufUnlock, b4k, 4)(b4k), "-");
        CALL_HR("mf.buf.unlock2",      COM_FN(fn_BufUnlock, b4k, 4)(b4k), "-");
        bp = NULL;
        CALL_HR("mf.buf.lock_optnull", COM_FN(fn_BufLock, b4k, 3)(b4k, &bp, NULL, NULL),
                E("nn=%d;eq=%d", bp != NULL, (bp && memcmp(bp, "SWEEP12_MF_DATA!", 16) == 0) ? 1 : 0));
        COM_FN(fn_BufUnlock, b4k, 4)(b4k);
        CALL_HR("mf.buf.max_null",     COM_FN(fn_BufGetLen, b4k, 7)(b4k, NULL), "-");
        CALL_HR("mf.buf.cur_null",     COM_FN(fn_BufGetLen, b4k, 5)(b4k, NULL), "-");
        CALL_HR("mf.buf.lock_null",    COM_FN(fn_BufLock, b4k, 3)(b4k, NULL, &mx, &cur), "-");
    } else {
        static const char *const sk[] = {
            "mf.buf.max", "mf.buf.max_null", "mf.buf.cur0", "mf.buf.cur_null", "mf.buf.setcur_100",
            "mf.buf.cur_100", "mf.buf.setcur_4096", "mf.buf.setcur_4097", "mf.buf.setcur_maxu32",
            "mf.buf.lock_null", "mf.buf.lock_full", "mf.buf.unlock1", "mf.buf.unlock2", "mf.buf.lock_optnull"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_buf");
    }

    if (b0) {
        DWORD mx = 99;
        CALL_HR("mf.buf0.max",      COM_FN(fn_BufGetLen, b0, 7)(b0, &mx), E("max=%lu", (unsigned long)mx));
        CALL_HR("mf.buf0.setcur_0", COM_FN(fn_BufSetLen, b0, 6)(b0, 0), "-");
        CALL_HR("mf.buf0.setcur_1", COM_FN(fn_BufSetLen, b0, 6)(b0, 1), "-");
    } else {
        emit_skip("mf.buf0.max", "no_b0");
        emit_skip("mf.buf0.setcur_0", "no_b0");
        emit_skip("mf.buf0.setcur_1", "no_b0");
    }
    safe_release(&b0);
    safe_release(&b16);
    safe_release(&b4k);

    /* 3e. MFCreateSample */
    void *smp = NULL;
    if (pCrSmp) {
        CALL_HR("mf.smp.create",      pCrSmp(&smp), E("nn=%d", smp != NULL));
        CALL_HR("mf.smp.create_null", pCrSmp(NULL), "-");
    } else {
        emit_skip("mf.smp.create", "no_mf");
        emit_skip("mf.smp.create_null", "no_mf");
    }

    if (smp && pCrBuf) {
        DWORD cnt = 99, tot = 99, flg = 99;
        LONGLONG t = 0, dur = 0;
        void *sb1 = NULL, *sb2 = NULL, *got = NULL, *contig = NULL;

        CALL_HR("mf.smp.cnt0",       COM_FN(fn_SmpGetDword, smp, 39)(smp, &cnt), E("cnt=%lu", (unsigned long)cnt));
        CALL_HR("mf.smp.tot0",       COM_FN(fn_SmpGetDword, smp, 45)(smp, &tot), E("tot=%lu", (unsigned long)tot));
        CALL_HR("mf.smp.get_oob0",   COM_FN(fn_SmpGetBuf, smp, 40)(smp, 0, &got), E("nn=%d", got != NULL));
        safe_release(&got);
        CALL_HR("mf.smp.contig0",    COM_FN(fn_SmpConv, smp, 41)(smp, &contig), E("nn=%d", contig != NULL));
        safe_release(&contig);

        CALL_HR("mf.smp.time_unset", COM_FN(fn_SmpGetI64, smp, 35)(smp, &t), "-");
        CALL_HR("mf.smp.dur_unset",  COM_FN(fn_SmpGetI64, smp, 37)(smp, &dur), "-");
        CALL_HR("mf.smp.time_set",   COM_FN(fn_SmpSetI64, smp, 36)(smp, 12345678LL), "-");
        CALL_HR("mf.smp.time_get",   COM_FN(fn_SmpGetI64, smp, 35)(smp, &t), E("t=%lld", (long long)t));
        CALL_HR("mf.smp.dur_set",    COM_FN(fn_SmpSetI64, smp, 38)(smp, 333333LL), "-");
        CALL_HR("mf.smp.dur_get",    COM_FN(fn_SmpGetI64, smp, 37)(smp, &dur), E("d=%lld", (long long)dur));
        CALL_HR("mf.smp.flags_get0", COM_FN(fn_SmpGetDword, smp, 33)(smp, &flg), E("f=%lu", (unsigned long)flg));
        CALL_HR("mf.smp.flags_set",  COM_FN(fn_SmpSetDword, smp, 34)(smp, 1u), "-");
        CALL_HR("mf.smp.flags_get1", COM_FN(fn_SmpGetDword, smp, 33)(smp, &flg), E("f=%lu", (unsigned long)flg));

        /* Add 2 buffers ("ABCD" + "EFGH"), verify ConvertToContiguousBuffer */
        CALL_HR("mf.smp.add_null",   COM_FN(fn_SmpAddBuf, smp, 42)(smp, NULL), "-");
        if (SUCCEEDED(pCrBuf(8, &sb1)) && sb1) {
            BYTE *p = NULL;
            if (SUCCEEDED(COM_FN(fn_BufLock, sb1, 3)(sb1, &p, NULL, NULL)) && p) {
                memcpy(p, "ABCD", 4);
                COM_FN(fn_BufUnlock, sb1, 4)(sb1);
            }
            COM_FN(fn_BufSetLen, sb1, 6)(sb1, 4);
        }
        if (SUCCEEDED(pCrBuf(8, &sb2)) && sb2) {
            BYTE *p = NULL;
            if (SUCCEEDED(COM_FN(fn_BufLock, sb2, 3)(sb2, &p, NULL, NULL)) && p) {
                memcpy(p, "EFGH", 4);
                COM_FN(fn_BufUnlock, sb2, 4)(sb2);
            }
            COM_FN(fn_BufSetLen, sb2, 6)(sb2, 4);
        }
        CALL_HR("mf.smp.add1",       COM_FN(fn_SmpAddBuf, smp, 42)(smp, sb1), "-");
        CALL_HR("mf.smp.add2",       COM_FN(fn_SmpAddBuf, smp, 42)(smp, sb2), "-");
        CALL_HR("mf.smp.cnt2",       COM_FN(fn_SmpGetDword, smp, 39)(smp, &cnt), E("cnt=%lu", (unsigned long)cnt));
        CALL_HR("mf.smp.tot8",       COM_FN(fn_SmpGetDword, smp, 45)(smp, &tot), E("tot=%lu", (unsigned long)tot));
        CALL_HR("mf.smp.get0",       COM_FN(fn_SmpGetBuf, smp, 40)(smp, 0, &got), E("nn=%d", got != NULL));
        safe_release(&got);
        CALL_HR("mf.smp.get1",       COM_FN(fn_SmpGetBuf, smp, 40)(smp, 1, &got), E("nn=%d", got != NULL));
        safe_release(&got);
        CALL_HR("mf.smp.get_oob2",   COM_FN(fn_SmpGetBuf, smp, 40)(smp, 2, &got), E("nn=%d", got != NULL));
        safe_release(&got);

        CALL_HR("mf.smp.contig2",    COM_FN(fn_SmpConv, smp, 41)(smp, &contig), E("nn=%d", contig != NULL));
        if (contig) {
            BYTE *p = NULL; DWORD clen = 0;
            COM_FN(fn_BufGetLen, contig, 5)(contig, &clen);
            int eq = 0;
            if (SUCCEEDED(COM_FN(fn_BufLock, contig, 3)(contig, &p, NULL, NULL)) && p && clen == 8) {
                eq = (memcmp(p, "ABCDEFGH", 8) == 0);
                COM_FN(fn_BufUnlock, contig, 4)(contig);
            }
            emit_hr("mf.smp.contig_verify", S_OK, E("len=%lu;eq=%d", (unsigned long)clen, eq));
            safe_release(&contig);
        } else {
            emit_skip("mf.smp.contig_verify", "no_contig");
        }
        CALL_HR("mf.smp.cnt_after_c", COM_FN(fn_SmpGetDword, smp, 39)(smp, &cnt), E("cnt=%lu", (unsigned long)cnt));
        CALL_HR("mf.smp.rm_oob",      COM_FN(fn_SmpSetDword, smp, 43)(smp, 5u), "-");
        /* Run NULL-out probes after all smp writes so a caught AV cannot leak smp's SRWLOCK */
        CALL_HR("mf.smp.time_null",  COM_FN(fn_SmpGetI64, smp, 35)(smp, NULL), "-");
        CALL_HR("mf.smp.dur_null",   COM_FN(fn_SmpGetI64, smp, 37)(smp, NULL), "-");
        CALL_HR("mf.smp.get_null",   COM_FN(fn_SmpGetBuf, smp, 40)(smp, 0, NULL), "-");
        CALL_HR("mf.smp.rm0",         COM_FN(fn_SmpSetDword, smp, 43)(smp, 0u), "-");
        CALL_HR("mf.smp.rmall",       COM_FN(fn_SmpVoid, smp, 44)(smp), "-");
        CALL_HR("mf.smp.cnt_end",     COM_FN(fn_SmpGetDword, smp, 39)(smp, &cnt), E("cnt=%lu", (unsigned long)cnt));
        safe_release(&sb2);
        safe_release(&sb1);
    } else {
        static const char *const sk[] = {
            "mf.smp.cnt0", "mf.smp.tot0", "mf.smp.get_oob0", "mf.smp.contig0", "mf.smp.time_unset",
            "mf.smp.dur_unset", "mf.smp.time_set", "mf.smp.time_get", "mf.smp.time_null",
            "mf.smp.dur_set", "mf.smp.dur_get", "mf.smp.dur_null", "mf.smp.flags_get0",
            "mf.smp.flags_set", "mf.smp.flags_get1", "mf.smp.add_null", "mf.smp.add1", "mf.smp.add2",
            "mf.smp.cnt2", "mf.smp.tot8", "mf.smp.get0", "mf.smp.get1", "mf.smp.get_oob2",
            "mf.smp.get_null", "mf.smp.contig2", "mf.smp.contig_verify", "mf.smp.cnt_after_c",
            "mf.smp.rm_oob", "mf.smp.rm0", "mf.smp.rmall", "mf.smp.cnt_end"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_smp");
    }
    safe_release(&smp);

    if (mf_started && pShutdown) {
        CALL_HR("mf.shutdown.final", pShutdown(), "-");
    } else {
        emit_skip("mf.shutdown.final", "not_started");
    }
}

/* =========================================================================
 * Section 4: Software DXGI / D3D11 (dxgi.dll, d3d11.dll)
 * ========================================================================= */
static void probe_dxgi_d3d11(void)
{
    typedef HRESULT (WINAPI *fn_CreateDXGIFac)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_D3D11CreateDev)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
    /* IDXGIFactory / IDXGIFactory1 / IDXGIAdapter1 */
    typedef HRESULT (STDMETHODCALLTYPE *fn_EnumAdap)(void *, UINT, void **);
    typedef BOOL    (STDMETHODCALLTYPE *fn_IsCurrent)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetDesc)(void *, SW_DXGI_ADAPTER_DESC *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetDesc1)(void *, SW_DXGI_ADAPTER_DESC1 *);
    /* ID3D11Device slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrBuf)(void *, const SW_D3D11_BUFFER_DESC *, const SW_D3D11_SUBRESOURCE_DATA *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrTex2D)(void *, const SW_D3D11_TEXTURE2D_DESC *, const SW_D3D11_SUBRESOURCE_DATA *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrIL)(void *, const SW_D3D11_INPUT_ELEMENT_DESC *, UINT, const void *, SIZE_T, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrShader)(void *, const void *, SIZE_T, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrBlend)(void *, const SW_D3D11_BLEND_DESC *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrDS)(void *, const SW_D3D11_DEPTH_STENCIL_DESC *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrRS)(void *, const SW_D3D11_RASTERIZER_DESC *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrSamp)(void *, const SW_D3D11_SAMPLER_DESC *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CrQuery)(void *, const SW_D3D11_QUERY_DESC *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ChkFmt)(void *, UINT, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ChkMSAA)(void *, UINT, UINT, UINT *);
    typedef UINT    (STDMETHODCALLTYPE *fn_DevU32)(void *);
    /* ID3D11DeviceContext slots */
    typedef HRESULT (STDMETHODCALLTYPE *fn_CtxMap)(void *, void *, UINT, UINT, UINT, SW_D3D11_MAPPED_SUBRESOURCE *);
    typedef void    (STDMETHODCALLTYPE *fn_CtxUnmap)(void *, void *, UINT);
    typedef void    (STDMETHODCALLTYPE *fn_CtxAsync)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CtxGetData)(void *, void *, void *, UINT, UINT);
    typedef void    (STDMETHODCALLTYPE *fn_CtxCopyRes)(void *, void *, void *);
    typedef void    (STDMETHODCALLTYPE *fn_CtxFlush)(void *);
    /* Resource / Query getters */
    typedef void    (STDMETHODCALLTYPE *fn_BufDesc)(void *, SW_D3D11_BUFFER_DESC *);
    typedef void    (STDMETHODCALLTYPE *fn_Tex2DDesc)(void *, SW_D3D11_TEXTURE2D_DESC *);
    typedef UINT    (STDMETHODCALLTYPE *fn_QDataSz)(void *);
    typedef void    (STDMETHODCALLTYPE *fn_QDesc)(void *, SW_D3D11_QUERY_DESC *);

    fn_CreateDXGIFac   pCrDXGI  = (fn_CreateDXGIFac)gpa("dxgi.dll", "CreateDXGIFactory");
    fn_CreateDXGIFac   pCrDXGI1 = (fn_CreateDXGIFac)gpa("dxgi.dll", "CreateDXGIFactory1");
    fn_D3D11CreateDev  pCrD3D11 = (fn_D3D11CreateDev)gpa("d3d11.dll", "D3D11CreateDevice");

    void *dfac = NULL, *dfac1 = NULL, *tmp = NULL;

    /* 4a. DXGI Factory & Adapter1 */
    if (pCrDXGI) {
        CALL_HR("dxgi.fac.ok",      pCrDXGI(&SW_IID_IDXGIFactory, &dfac), E("nn=%d", dfac != NULL));
        tmp = NULL;
        CALL_HR("dxgi.fac.iid1",    pCrDXGI(&SW_IID_IDXGIFactory1, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.fac.badiid",  pCrDXGI(&SW_GUID_BOGUS, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.fac.nullout", pCrDXGI(&SW_IID_IDXGIFactory, NULL), "-");
    } else {
        emit_skip("dxgi.fac.ok", "no_dxgi"); emit_skip("dxgi.fac.iid1", "no_dxgi");
        emit_skip("dxgi.fac.badiid", "no_dxgi"); emit_skip("dxgi.fac.nullout", "no_dxgi");
    }

    if (pCrDXGI1) {
        CALL_HR("dxgi.fac1.ok",      pCrDXGI1(&SW_IID_IDXGIFactory1, &dfac1), E("nn=%d", dfac1 != NULL));
        tmp = NULL;
        CALL_HR("dxgi.fac1.iid0",    pCrDXGI1(&SW_IID_IDXGIFactory, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.fac1.badiid",  pCrDXGI1(&SW_GUID_BOGUS, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.fac1.nullout", pCrDXGI1(&SW_IID_IDXGIFactory1, NULL), "-");
    } else {
        emit_skip("dxgi.fac1.ok", "no_dxgi"); emit_skip("dxgi.fac1.iid0", "no_dxgi");
        emit_skip("dxgi.fac1.badiid", "no_dxgi"); emit_skip("dxgi.fac1.nullout", "no_dxgi");
    }

    if (dfac1) {
        void *ad0 = NULL, *ad1 = NULL;
        CALL_HR("dxgi.enum0.ok",       COM_FN(fn_EnumAdap, dfac1, 7)(dfac1, 0, &ad0), E("nn=%d", ad0 != NULL));
        CALL_HR("dxgi.enum0.oob",      COM_FN(fn_EnumAdap, dfac1, 7)(dfac1, 999u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.enum0.nullout",  COM_FN(fn_EnumAdap, dfac1, 7)(dfac1, 0, NULL), "-");

        CALL_HR("dxgi.enum1.ok",       COM_FN(fn_EnumAdap, dfac1, 12)(dfac1, 0, &ad1), E("nn=%d", ad1 != NULL));
        CALL_HR("dxgi.enum1.oob",      COM_FN(fn_EnumAdap, dfac1, 12)(dfac1, 999u, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        CALL_HR("dxgi.enum1.nullout",  COM_FN(fn_EnumAdap, dfac1, 12)(dfac1, 0, NULL), "-");
        CALL_I64("dxgi.fac1.iscurrent",COM_FN(fn_IsCurrent, dfac1, 13)(dfac1) ? 1 : 0, "-");

        if (ad1) {
            /* NEVER emit GPU vendor/device/LUID/name — only HR and desc_nonempty boolean */
            SW_DXGI_ADAPTER_DESC d0;
            SW_DXGI_ADAPTER_DESC1 d1;
            memset(&d0, 0, sizeof(d0));
            memset(&d1, 0, sizeof(d1));
            CALL_HR("dxgi.adap.getdesc",      COM_FN(fn_GetDesc, ad1, 8)(ad1, &d0), E("nonempty=%d", d0.Description[0] != 0));
            CALL_HR("dxgi.adap.getdesc_null", COM_FN(fn_GetDesc, ad1, 8)(ad1, NULL), "-");
            CALL_HR("dxgi.adap.getdesc1",     COM_FN(fn_GetDesc1, ad1, 10)(ad1, &d1), E("nonempty=%d", d1.Description[0] != 0));
            CALL_HR("dxgi.adap.getdesc1_null",COM_FN(fn_GetDesc1, ad1, 10)(ad1, NULL), "-");
        } else {
            emit_skip("dxgi.adap.getdesc", "no_ad1"); emit_skip("dxgi.adap.getdesc_null", "no_ad1");
            emit_skip("dxgi.adap.getdesc1", "no_ad1"); emit_skip("dxgi.adap.getdesc1_null", "no_ad1");
        }
        safe_release(&ad1);
        safe_release(&ad0);
    } else {
        static const char *const sk[] = {
            "dxgi.enum0.ok", "dxgi.enum0.oob", "dxgi.enum0.nullout",
            "dxgi.enum1.ok", "dxgi.enum1.oob", "dxgi.enum1.nullout", "dxgi.fac1.iscurrent",
            "dxgi.adap.getdesc", "dxgi.adap.getdesc_null", "dxgi.adap.getdesc1", "dxgi.adap.getdesc1_null"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_dfac1");
    }
    safe_release(&dfac1);
    safe_release(&dfac);

    /* 4b. D3D11CreateDevice (WARP software renderer) */
    void *dev = NULL, *ctx = NULL;
    UINT fl = 0;
    const UINT fl_11[] = { 0xb000u /*11_0*/, 0xa000u /*10_0*/, 0x9100u /*9_1*/ };
    const UINT fl_bad[] = { 0x1234u };

    if (pCrD3D11) {
        CALL_HR("d3d11.create.bad_drv",    pCrD3D11(NULL, 99u, NULL, 0, fl_11, 3, 7u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        CALL_HR("d3d11.create.unk_nullad", pCrD3D11(NULL, 0u, NULL, 0, fl_11, 3, 7u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        CALL_HR("d3d11.create.sdk0",       pCrD3D11(NULL, 5u, NULL, 0, fl_11, 3, 0u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        CALL_HR("d3d11.create.sdk999",     pCrD3D11(NULL, 5u, NULL, 0, fl_11, 3, 999u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        CALL_HR("d3d11.create.null_fl_cnt1",pCrD3D11(NULL, 5u, NULL, 0, NULL, 1, 7u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        CALL_HR("d3d11.create.bad_fl",     pCrD3D11(NULL, 5u, NULL, 0, fl_bad, 1, 7u, &tmp, &fl, NULL), "-");
        safe_release(&tmp);
        fl = 0;
        CALL_HR("d3d11.create.warp_probe", pCrD3D11(NULL, 5u /*WARP*/, NULL, 0, fl_11, 3, 7u, NULL, &fl, NULL),
                E("fl_ge10=%d", fl >= 0xa000u ? 1 : 0));
        fl = 0;
        CALL_HR("d3d11.create.warp_ok",    pCrD3D11(NULL, 5u /*WARP*/, NULL, 0, fl_11, 3, 7u, &dev, &fl, &ctx),
                E("dev=%d;ctx=%d;fl_ge10=%d", dev != NULL, ctx != NULL, fl >= 0xa000u ? 1 : 0));
    } else {
        static const char *const sk[] = {
            "d3d11.create.bad_drv", "d3d11.create.unk_nullad", "d3d11.create.sdk0",
            "d3d11.create.sdk999", "d3d11.create.null_fl_cnt1", "d3d11.create.bad_fl",
            "d3d11.create.warp_probe", "d3d11.create.warp_ok"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_d3d11");
    }

    if (dev && ctx) {
        CALL_I64("d3d11.dev.fl_ge10",  COM_FN(fn_DevU32, dev, 37)(dev) >= 0xa000u ? 1 : 0, "-");
        CALL_U32("d3d11.dev.flags",    COM_FN(fn_DevU32, dev, 38)(dev), "-");
        CALL_I64("d3d11.ctx.type",     COM_FN(fn_DevU32, ctx, 112)(ctx), "-");

        /* 4c. CheckFormatSupport & CheckMultisampleQualityLevels */
        UINT sup = 0, ql = 0;
        CALL_HR("d3d11.fmt.rgba8",     COM_FN(fn_ChkFmt, dev, 29)(dev, 28u /*R8G8B8A8_UNORM*/, &sup),
                E("tex2d=%d;rt=%d;samp=%d", (sup & 0x20u) != 0, (sup & 0x4000u) != 0, (sup & 0x200u) != 0));
        sup = 0;
        CALL_HR("d3d11.fmt.bgra8",     COM_FN(fn_ChkFmt, dev, 29)(dev, 87u /*B8G8R8A8_UNORM*/, &sup),
                E("tex2d=%d;rt=%d", (sup & 0x20u) != 0, (sup & 0x4000u) != 0));
        sup = 0;
        CALL_HR("d3d11.fmt.r32f",      COM_FN(fn_ChkFmt, dev, 29)(dev, 41u /*R32_FLOAT*/, &sup), E("nz=%d", sup != 0));
        sup = 0;
        CALL_HR("d3d11.fmt.unknown",   COM_FN(fn_ChkFmt, dev, 29)(dev, 0u, &sup), E("sup=%u", sup));
        sup = 0;
        CALL_HR("d3d11.fmt.bad9999",   COM_FN(fn_ChkFmt, dev, 29)(dev, 9999u, &sup), E("sup=%u", sup));
        CALL_HR("d3d11.fmt.null_out",  COM_FN(fn_ChkFmt, dev, 29)(dev, 28u, NULL), "-");

        ql = 99;
        CALL_HR("d3d11.msaa.rgba8_1",  COM_FN(fn_ChkMSAA, dev, 30)(dev, 28u, 1u, &ql), E("gt0=%d", ql > 0u));
        ql = 99;
        CALL_HR("d3d11.msaa.rgba8_4",  COM_FN(fn_ChkMSAA, dev, 30)(dev, 28u, 4u, &ql), E("gt0=%d", ql > 0u));
        ql = 99;
        CALL_HR("d3d11.msaa.rgba8_0",  COM_FN(fn_ChkMSAA, dev, 30)(dev, 28u, 0u, &ql), E("ql=%u", ql));
        ql = 99;
        CALL_HR("d3d11.msaa.rgba8_100",COM_FN(fn_ChkMSAA, dev, 30)(dev, 28u, 100u, &ql), E("ql=%u", ql));
        ql = 99;
        CALL_HR("d3d11.msaa.unk_1",    COM_FN(fn_ChkMSAA, dev, 30)(dev, 0u, 1u, &ql), E("ql=%u", ql));
        ql = 99;
        CALL_HR("d3d11.msaa.bad_1",    COM_FN(fn_ChkMSAA, dev, 30)(dev, 9999u, 1u, &ql), E("ql=%u", ql));
        CALL_HR("d3d11.msaa.null_out", COM_FN(fn_ChkMSAA, dev, 30)(dev, 28u, 1u, NULL), "-");

        /* 4d. CreateBuffer matrix + staging Map/Unmap */
        SW_D3D11_BUFFER_DESC bd;
        void *buf = NULL;
        BYTE init64[64];
        for (size_t i = 0; i < 64; i++) init64[i] = (BYTE)(i ^ 0x5Au);
        SW_D3D11_SUBRESOURCE_DATA srd = { init64, 0, 0 };

        CALL_HR("d3d11.buf.null_desc", COM_FN(fn_CrBuf, dev, 3)(dev, NULL, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        memset(&bd, 0, sizeof(bd)); bd.ByteWidth = 0; bd.BindFlags = 1u /*VB*/;
        CALL_HR("d3d11.buf.zero_bw", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 64; bd.Usage = 0 /*DEFAULT*/; bd.BindFlags = 1u /*VB*/;
        CALL_HR("d3d11.buf.vb_ok", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        if (buf) {
            SW_D3D11_BUFFER_DESC gd; memset(&gd, 0, sizeof(gd));
            COM_FN(fn_BufDesc, buf, 10)(buf, &gd);
            emit_hr("d3d11.buf.vb_desc", S_OK, E("bw=%u;bind=%u", gd.ByteWidth, gd.BindFlags));
            safe_release(&buf);
        } else {
            emit_skip("d3d11.buf.vb_desc", "no_buf");
        }
        CALL_HR("d3d11.buf.vb_nullout", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, NULL), "-");

        bd.ByteWidth = 16; bd.BindFlags = 4u /*CB*/;
        CALL_HR("d3d11.buf.cb_16", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 10; bd.BindFlags = 4u /*CB*/;
        CALL_HR("d3d11.buf.cb_misalign10", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 24; bd.BindFlags = 4u /*CB*/;
        CALL_HR("d3d11.buf.cb_misalign24", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 64; bd.Usage = 1u /*IMMUTABLE*/; bd.BindFlags = 1u;
        CALL_HR("d3d11.buf.imm_nodata", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);
        CALL_HR("d3d11.buf.imm_ok",     COM_FN(fn_CrBuf, dev, 3)(dev, &bd, &srd, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 32; bd.Usage = 3u /*STAGING*/; bd.BindFlags = 1u; bd.CPUAccessFlags = 0x30000u;
        CALL_HR("d3d11.buf.stg_bind_bad", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 32; bd.Usage = 99u; bd.BindFlags = 1u; bd.CPUAccessFlags = 0;
        CALL_HR("d3d11.buf.bad_usage", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        safe_release(&buf);

        bd.ByteWidth = 32; bd.Usage = 3u /*STAGING*/; bd.BindFlags = 0; bd.CPUAccessFlags = 0x30000u /*R|W*/;
        CALL_HR("d3d11.buf.stg_ok", COM_FN(fn_CrBuf, dev, 3)(dev, &bd, NULL, &buf), E("nn=%d", buf != NULL));
        if (buf) {
            SW_D3D11_MAPPED_SUBRESOURCE ms;
            memset(&ms, 0, sizeof(ms));
            CALL_HR("d3d11.buf.map_rw", COM_FN(fn_CtxMap, ctx, 14)(ctx, buf, 0, 3u /*RW*/, 0, &ms), E("nn=%d", ms.pData != NULL));
            if (ms.pData) {
                memcpy(ms.pData, "D3D11_STAGING_BUF_TEST_012345678", 32);
                COM_FN(fn_CtxUnmap, ctx, 15)(ctx, buf, 0);
            }
            memset(&ms, 0, sizeof(ms));
            CALL_HR("d3d11.buf.map_r_verify", COM_FN(fn_CtxMap, ctx, 14)(ctx, buf, 0, 1u /*R*/, 0, &ms),
                    E("nn=%d;eq=%d", ms.pData != NULL, (ms.pData && memcmp(ms.pData, "D3D11_STAGING_BUF_TEST_012345678", 32) == 0) ? 1 : 0));
            if (ms.pData) COM_FN(fn_CtxUnmap, ctx, 15)(ctx, buf, 0);
            safe_release(&buf);
        } else {
            emit_skip("d3d11.buf.map_rw", "no_stg");
            emit_skip("d3d11.buf.map_r_verify", "no_stg");
        }

        /* 4e. CreateTexture2D, Map/Unmap, CopyResource */
        SW_D3D11_TEXTURE2D_DESC td;
        void *texA = NULL, *texB = NULL, *texC = NULL;
        CALL_HR("d3d11.tex2d.null_desc", COM_FN(fn_CrTex2D, dev, 5)(dev, NULL, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);

        memset(&td, 0, sizeof(td));
        td.Width = 0; td.Height = 0; td.MipLevels = 1; td.ArraySize = 1;
        td.Format = 28u; td.SampleDesc.Count = 1; td.Usage = 3u; td.CPUAccessFlags = 0x30000u;
        CALL_HR("d3d11.tex2d.0x0", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        td.Width = 4; td.Height = 0;
        CALL_HR("d3d11.tex2d.4x0", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        td.Width = 0; td.Height = 4;
        CALL_HR("d3d11.tex2d.0x4", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        td.Width = 4; td.Height = 4; td.Format = 0u;
        CALL_HR("d3d11.tex2d.fmt0", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);
        td.Format = 9999u;
        CALL_HR("d3d11.tex2d.fmt_bad", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &tmp), E("nn=%d", tmp != NULL));
        safe_release(&tmp);

        td.Format = 28u /*R8G8B8A8_UNORM*/;
        CALL_HR("d3d11.tex2d.stg_nullout", COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, NULL), "-");
        CALL_HR("d3d11.tex2d.stg_4x4_a",   COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &texA), E("nn=%d", texA != NULL));
        CALL_HR("d3d11.tex2d.stg_4x4_b",   COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &texB), E("nn=%d", texB != NULL));
        td.Width = 8; td.Height = 8;
        CALL_HR("d3d11.tex2d.stg_8x8_c",   COM_FN(fn_CrTex2D, dev, 5)(dev, &td, NULL, &texC), E("nn=%d", texC != NULL));

        if (texA && texB && texC) {
            SW_D3D11_TEXTURE2D_DESC gtd; memset(&gtd, 0, sizeof(gtd));
            COM_FN(fn_Tex2DDesc, texA, 10)(texA, &gtd);
            emit_hr("d3d11.tex2d.desc", S_OK, E("w=%u;h=%u;fmt=%u", gtd.Width, gtd.Height, gtd.Format));

            SW_D3D11_MAPPED_SUBRESOURCE ms;
            memset(&ms, 0, sizeof(ms));
            CALL_HR("d3d11.tex2d.map_rw", COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 0, 3u /*RW*/, 0, &ms),
                    E("nn=%d;pitch_ge16=%d", ms.pData != NULL, ms.RowPitch >= 16u));
            if (ms.pData && ms.RowPitch >= 16u) {
                for (UINT y = 0; y < 4; y++) {
                    BYTE *row = (BYTE *)ms.pData + y * ms.RowPitch;
                    for (UINT x = 0; x < 16; x++) row[x] = (BYTE)(y * 32u + x + 1u);
                }
                COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texA, 0);
            }
            PROBE_TRY("d3d11.tex2d.map_bad0", {
                HRESULT mhr = COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 0, 0u, 0, &ms);
                emit_hr(_pk, mhr, "-");
                if (SUCCEEDED(mhr)) COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texA, 0);
            });
            PROBE_TRY("d3d11.tex2d.map_bad99", {
                HRESULT mhr = COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 0, 99u, 0, &ms);
                emit_hr(_pk, mhr, "-");
                if (SUCCEEDED(mhr)) COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texA, 0);
            });
            PROBE_TRY("d3d11.tex2d.map_discard", {
                HRESULT mhr = COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 0, 4u /*DISCARD*/, 0, &ms);
                emit_hr(_pk, mhr, "-");
                if (SUCCEEDED(mhr)) COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texA, 0);
            });
            CALL_HR("d3d11.tex2d.map_nullout", COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 0, 1u, 0, NULL), "-");
            CALL_HR("d3d11.tex2d.map_oobsub",  COM_FN(fn_CtxMap, ctx, 14)(ctx, texA, 5u, 1u, 0, &ms), "-");

            /* CopyResource matching 4x4 -> verify bytes */
            PROBE_TRY("d3d11.tex2d.copy_match", {
                COM_FN(fn_CtxCopyRes, ctx, 47)(ctx, texB, texA);
                SW_D3D11_MAPPED_SUBRESOURCE mb;
                memset(&mb, 0, sizeof(mb));
                HRESULT mhr = COM_FN(fn_CtxMap, ctx, 14)(ctx, texB, 0, 1u /*READ*/, 0, &mb);
                int ok = 0;
                if (SUCCEEDED(mhr) && mb.pData && mb.RowPitch >= 16u) {
                    ok = 1;
                    for (UINT y = 0; y < 4 && ok; y++) {
                        const BYTE *row = (const BYTE *)mb.pData + y * mb.RowPitch;
                        for (UINT x = 0; x < 16; x++) {
                            if (row[x] != (BYTE)(y * 32u + x + 1u)) { ok = 0; break; }
                        }
                    }
                    COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texB, 0);
                }
                emit_hr(_pk, mhr, E("eq=%d", ok));
            });

            /* CopyResource mismatched 8x8 <- 4x4 (must not crash; texC stays zeroed/sentinel) */
            PROBE_TRY("d3d11.tex2d.copy_mismatch", {
                SW_D3D11_MAPPED_SUBRESOURCE mc;
                memset(&mc, 0, sizeof(mc));
                if (SUCCEEDED(COM_FN(fn_CtxMap, ctx, 14)(ctx, texC, 0, 2u /*WRITE*/, 0, &mc)) && mc.pData) {
                    memset(mc.pData, 0x5Au, 16);
                    COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texC, 0);
                }
                COM_FN(fn_CtxCopyRes, ctx, 47)(ctx, texC, texA);
                int unchanged = 0;
                memset(&mc, 0, sizeof(mc));
                if (SUCCEEDED(COM_FN(fn_CtxMap, ctx, 14)(ctx, texC, 0, 1u /*READ*/, 0, &mc)) && mc.pData) {
                    unchanged = (((const BYTE *)mc.pData)[0] == 0x5Au) ? 1 : 0;
                    COM_FN(fn_CtxUnmap, ctx, 15)(ctx, texC, 0);
                }
                emit_void(_pk, E("unchanged=%d", unchanged));
            });
            PROBE_TRY("d3d11.tex2d.copy_null_dst", { COM_FN(fn_CtxCopyRes, ctx, 47)(ctx, NULL, texA); emit_void(_pk, "ok"); });
            PROBE_TRY("d3d11.tex2d.copy_null_src", { COM_FN(fn_CtxCopyRes, ctx, 47)(ctx, texB, NULL); emit_void(_pk, "ok"); });
        } else {
            static const char *const sk[] = {
                "d3d11.tex2d.desc", "d3d11.tex2d.map_rw", "d3d11.tex2d.map_bad0", "d3d11.tex2d.map_bad99",
                "d3d11.tex2d.map_discard", "d3d11.tex2d.map_nullout", "d3d11.tex2d.map_oobsub",
                "d3d11.tex2d.copy_match", "d3d11.tex2d.copy_mismatch",
                "d3d11.tex2d.copy_null_dst", "d3d11.tex2d.copy_null_src"
            };
            for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_tex");
        }
        safe_release(&texC);
        safe_release(&texB);
        safe_release(&texA);

        /* 4f. State objects: Sampler, Blend, DepthStencil, Rasterizer */
        {
            SW_D3D11_SAMPLER_DESC sd;
            memset(&sd, 0, sizeof(sd));
            sd.Filter = 0x15u /*MIN_MAG_MIP_LINEAR*/; sd.AddressU = 3u; sd.AddressV = 3u; sd.AddressW = 3u;
            sd.MaxAnisotropy = 1u; sd.ComparisonFunc = 1u /*NEVER*/; sd.MaxLOD = 1e30f;
            CALL_HR("d3d11.samp.null_desc", COM_FN(fn_CrSamp, dev, 23)(dev, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.samp.ok",        COM_FN(fn_CrSamp, dev, 23)(dev, &sd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            CALL_HR("d3d11.samp.nullout",   COM_FN(fn_CrSamp, dev, 23)(dev, &sd, NULL), "-");
            sd.Filter = 999u;
            CALL_HR("d3d11.samp.bad_filt",  COM_FN(fn_CrSamp, dev, 23)(dev, &sd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            sd.Filter = 0x15u; sd.AddressU = 0u;
            CALL_HR("d3d11.samp.bad_addr",  COM_FN(fn_CrSamp, dev, 23)(dev, &sd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
        }
        {
            SW_D3D11_BLEND_DESC bld;
            memset(&bld, 0, sizeof(bld));
            bld.RenderTarget[0].SrcBlend = 2u; bld.RenderTarget[0].DestBlend = 1u; bld.RenderTarget[0].BlendOp = 1u;
            bld.RenderTarget[0].SrcBlendAlpha = 2u; bld.RenderTarget[0].DestBlendAlpha = 1u; bld.RenderTarget[0].BlendOpAlpha = 1u;
            bld.RenderTarget[0].RenderTargetWriteMask = 0x0Fu;
            CALL_HR("d3d11.blend.null_desc", COM_FN(fn_CrBlend, dev, 20)(dev, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.blend.def_ok",    COM_FN(fn_CrBlend, dev, 20)(dev, &bld, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            CALL_HR("d3d11.blend.nullout",   COM_FN(fn_CrBlend, dev, 20)(dev, &bld, NULL), "-");
            bld.RenderTarget[0].BlendEnable = TRUE;
            bld.RenderTarget[0].SrcBlend = 5u /*SRC_ALPHA*/; bld.RenderTarget[0].DestBlend = 6u /*INV_SRC_ALPHA*/;
            CALL_HR("d3d11.blend.alpha_ok",  COM_FN(fn_CrBlend, dev, 20)(dev, &bld, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            bld.RenderTarget[0].SrcBlend = 0u;
            CALL_HR("d3d11.blend.bad_src",   COM_FN(fn_CrBlend, dev, 20)(dev, &bld, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            bld.RenderTarget[0].SrcBlend = 5u; bld.RenderTarget[0].BlendOp = 99u;
            CALL_HR("d3d11.blend.bad_op",    COM_FN(fn_CrBlend, dev, 20)(dev, &bld, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
        }
        {
            SW_D3D11_DEPTH_STENCIL_DESC dsd;
            memset(&dsd, 0, sizeof(dsd));
            dsd.DepthEnable = TRUE; dsd.DepthWriteMask = 1u; dsd.DepthFunc = 2u /*LESS*/;
            dsd.StencilReadMask = 0xFFu; dsd.StencilWriteMask = 0xFFu;
            dsd.FrontFace.StencilFailOp = 1u; dsd.FrontFace.StencilDepthFailOp = 1u;
            dsd.FrontFace.StencilPassOp = 1u; dsd.FrontFace.StencilFunc = 8u /*ALWAYS*/;
            dsd.BackFace = dsd.FrontFace;
            CALL_HR("d3d11.ds.null_desc", COM_FN(fn_CrDS, dev, 21)(dev, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.ds.ok",        COM_FN(fn_CrDS, dev, 21)(dev, &dsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            CALL_HR("d3d11.ds.nullout",   COM_FN(fn_CrDS, dev, 21)(dev, &dsd, NULL), "-");
            dsd.DepthFunc = 99u;
            CALL_HR("d3d11.ds.bad_func",  COM_FN(fn_CrDS, dev, 21)(dev, &dsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            dsd.DepthFunc = 2u; dsd.DepthWriteMask = 99u;
            CALL_HR("d3d11.ds.bad_mask",  COM_FN(fn_CrDS, dev, 21)(dev, &dsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
        }
        {
            SW_D3D11_RASTERIZER_DESC rsd;
            memset(&rsd, 0, sizeof(rsd));
            rsd.FillMode = 3u /*SOLID*/; rsd.CullMode = 3u /*BACK*/; rsd.DepthClipEnable = TRUE;
            CALL_HR("d3d11.rs.null_desc", COM_FN(fn_CrRS, dev, 22)(dev, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.rs.ok",        COM_FN(fn_CrRS, dev, 22)(dev, &rsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            CALL_HR("d3d11.rs.nullout",   COM_FN(fn_CrRS, dev, 22)(dev, &rsd, NULL), "-");
            rsd.FillMode = 0u;
            CALL_HR("d3d11.rs.bad_fill",  COM_FN(fn_CrRS, dev, 22)(dev, &rsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
            rsd.FillMode = 3u; rsd.CullMode = 0u;
            CALL_HR("d3d11.rs.bad_cull",  COM_FN(fn_CrRS, dev, 22)(dev, &rsd, &tmp), E("nn=%d", tmp != NULL)); safe_release(&tmp);
        }

        /* 4g. InputLayout, VertexShader, PixelShader (NULL / garbage bytecode) */
        {
            static const BYTE bad_bc[64] = {
                'N','O','T','_','A','_','V','A','L','I','D','_','D','X','B','C',
                '_','S','H','A','D','E','R','_','B','Y','T','E','C','O','D','E',
                '_','P','A','Y','L','O','A','D','_','F','O','R','_','S','W','E',
                'E','P','1','2','_','O','R','A','C','L','E','_','T','E','S','T'
            };
            SW_D3D11_INPUT_ELEMENT_DESC ie = { "POSITION", 0, 6u /*R32G32B32_FLOAT*/, 0, 0, 0, 0 };
            CALL_HR("d3d11.il.null_elems", COM_FN(fn_CrIL, dev, 11)(dev, NULL, 1u, bad_bc, sizeof(bad_bc), &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.il.cnt0",       COM_FN(fn_CrIL, dev, 11)(dev, NULL, 0u, bad_bc, sizeof(bad_bc), &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.il.null_bc",    COM_FN(fn_CrIL, dev, 11)(dev, &ie, 1u, NULL, 0, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.il.garb_bc",    COM_FN(fn_CrIL, dev, 11)(dev, &ie, 1u, bad_bc, sizeof(bad_bc), &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.il.null_out",   COM_FN(fn_CrIL, dev, 11)(dev, &ie, 1u, bad_bc, sizeof(bad_bc), NULL), "-");

            CALL_HR("d3d11.vs.null0",      COM_FN(fn_CrShader, dev, 12)(dev, NULL, 0, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.vs.null16",     COM_FN(fn_CrShader, dev, 12)(dev, NULL, 16, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.vs.garb16",     COM_FN(fn_CrShader, dev, 12)(dev, bad_bc, 16, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.vs.garb64",     COM_FN(fn_CrShader, dev, 12)(dev, bad_bc, 64, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.vs.null_out",   COM_FN(fn_CrShader, dev, 12)(dev, bad_bc, 64, NULL, NULL), "-");

            CALL_HR("d3d11.ps.null0",      COM_FN(fn_CrShader, dev, 15)(dev, NULL, 0, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.ps.null16",     COM_FN(fn_CrShader, dev, 15)(dev, NULL, 16, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.ps.garb16",     COM_FN(fn_CrShader, dev, 15)(dev, bad_bc, 16, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.ps.garb64",     COM_FN(fn_CrShader, dev, 15)(dev, bad_bc, 64, NULL, &tmp), "-"); safe_release(&tmp);
            CALL_HR("d3d11.ps.null_out",   COM_FN(fn_CrShader, dev, 15)(dev, bad_bc, 64, NULL, NULL), "-");
        }

        /* 4h. CreateQuery (D3D11_QUERY_EVENT + Begin/End/GetData) */
        {
            SW_D3D11_QUERY_DESC qd = { 0u /*EVENT*/, 0u };
            void *qev = NULL, *qocc = NULL;
            CALL_HR("d3d11.q.null_desc", COM_FN(fn_CrQuery, dev, 24)(dev, NULL, &tmp), "-"); safe_release(&tmp);
            qd.Query = 999u;
            CALL_HR("d3d11.q.bad_type",  COM_FN(fn_CrQuery, dev, 24)(dev, &qd, &tmp), "-"); safe_release(&tmp);
            qd.Query = 0u;
            CALL_HR("d3d11.q.ev_nullout",COM_FN(fn_CrQuery, dev, 24)(dev, &qd, NULL), "-");
            CALL_HR("d3d11.q.ev_ok",     COM_FN(fn_CrQuery, dev, 24)(dev, &qd, &qev), E("nn=%d", qev != NULL));
            qd.Query = 1u /*OCCLUSION*/;
            CALL_HR("d3d11.q.occ_ok",    COM_FN(fn_CrQuery, dev, 24)(dev, &qd, &qocc), E("nn=%d", qocc != NULL));
            safe_release(&qocc);

            if (qev) {
                CALL_I64("d3d11.q.ev_datasz", COM_FN(fn_QDataSz, qev, 7)(qev), "-");
                SW_D3D11_QUERY_DESC gqd = { 99u, 99u };
                COM_FN(fn_QDesc, qev, 8)(qev, &gqd);
                emit_hr("d3d11.q.ev_desc", S_OK, E("q=%u;m=%u", gqd.Query, gqd.MiscFlags));

                PROBE_TRY("d3d11.q.ev_begin_end", {
                    COM_FN(fn_CtxAsync, ctx, 27)(ctx, qev); /* Begin (ignored on EVENT) */
                    COM_FN(fn_CtxAsync, ctx, 28)(ctx, qev); /* End */
                    COM_FN(fn_CtxFlush, ctx, 111)(ctx);
                    emit_void(_pk, "ok");
                });
                PROBE_TRY("d3d11.q.ev_getdata_ok", {
                    BOOL val = 0;
                    HRESULT ghr = S_FALSE;
                    for (int tries = 0; tries < 2000 && ghr == S_FALSE; tries++) {
                        ghr = COM_FN(fn_CtxGetData, ctx, 29)(ctx, qev, &val, sizeof(val), 0);
                        if (ghr == S_FALSE) Sleep(0);
                    }
                    emit_hr(_pk, ghr, E("val=%d", val ? 1 : 0));
                });
                BOOL val = 0;
                CALL_HR("d3d11.q.ev_getdata_sz0",   COM_FN(fn_CtxGetData, ctx, 29)(ctx, qev, NULL, 0, 0), "-");
                CALL_HR("d3d11.q.ev_getdata_small", COM_FN(fn_CtxGetData, ctx, 29)(ctx, qev, &val, 2, 0), "-");
                CALL_HR("d3d11.q.ev_getdata_null",  COM_FN(fn_CtxGetData, ctx, 29)(ctx, qev, NULL, 4, 0), "-");
                safe_release(&qev);
            } else {
                static const char *const sk[] = {
                    "d3d11.q.ev_datasz", "d3d11.q.ev_desc", "d3d11.q.ev_begin_end",
                    "d3d11.q.ev_getdata_ok", "d3d11.q.ev_getdata_sz0",
                    "d3d11.q.ev_getdata_small", "d3d11.q.ev_getdata_null"
                };
                for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_qev");
            }
        }
    } else {
        static const char *const sk[] = {
            "d3d11.dev.fl_ge10", "d3d11.dev.flags", "d3d11.ctx.type",
            "d3d11.fmt.rgba8", "d3d11.fmt.bgra8", "d3d11.fmt.r32f", "d3d11.fmt.unknown",
            "d3d11.fmt.bad9999", "d3d11.fmt.null_out",
            "d3d11.msaa.rgba8_1", "d3d11.msaa.rgba8_4", "d3d11.msaa.rgba8_0", "d3d11.msaa.rgba8_100",
            "d3d11.msaa.unk_1", "d3d11.msaa.bad_1", "d3d11.msaa.null_out",
            "d3d11.buf.null_desc", "d3d11.buf.zero_bw", "d3d11.buf.vb_ok", "d3d11.buf.vb_desc",
            "d3d11.buf.vb_nullout", "d3d11.buf.cb_16", "d3d11.buf.cb_misalign10", "d3d11.buf.cb_misalign24",
            "d3d11.buf.imm_nodata", "d3d11.buf.imm_ok", "d3d11.buf.stg_bind_bad", "d3d11.buf.bad_usage",
            "d3d11.buf.stg_ok", "d3d11.buf.map_rw", "d3d11.buf.map_r_verify",
            "d3d11.tex2d.null_desc", "d3d11.tex2d.0x0", "d3d11.tex2d.4x0", "d3d11.tex2d.0x4",
            "d3d11.tex2d.fmt0", "d3d11.tex2d.fmt_bad", "d3d11.tex2d.stg_nullout",
            "d3d11.tex2d.stg_4x4_a", "d3d11.tex2d.stg_4x4_b", "d3d11.tex2d.stg_8x8_c",
            "d3d11.tex2d.desc", "d3d11.tex2d.map_rw", "d3d11.tex2d.map_bad0", "d3d11.tex2d.map_bad99",
            "d3d11.tex2d.map_discard", "d3d11.tex2d.map_nullout", "d3d11.tex2d.map_oobsub",
            "d3d11.tex2d.copy_match", "d3d11.tex2d.copy_mismatch",
            "d3d11.tex2d.copy_null_dst", "d3d11.tex2d.copy_null_src",
            "d3d11.samp.null_desc", "d3d11.samp.ok", "d3d11.samp.nullout", "d3d11.samp.bad_filt", "d3d11.samp.bad_addr",
            "d3d11.blend.null_desc", "d3d11.blend.def_ok", "d3d11.blend.nullout", "d3d11.blend.alpha_ok",
            "d3d11.blend.bad_src", "d3d11.blend.bad_op",
            "d3d11.ds.null_desc", "d3d11.ds.ok", "d3d11.ds.nullout", "d3d11.ds.bad_func", "d3d11.ds.bad_mask",
            "d3d11.rs.null_desc", "d3d11.rs.ok", "d3d11.rs.nullout", "d3d11.rs.bad_fill", "d3d11.rs.bad_cull",
            "d3d11.il.null_elems", "d3d11.il.cnt0", "d3d11.il.null_bc", "d3d11.il.garb_bc", "d3d11.il.null_out",
            "d3d11.vs.null0", "d3d11.vs.null16", "d3d11.vs.garb16", "d3d11.vs.garb64", "d3d11.vs.null_out",
            "d3d11.ps.null0", "d3d11.ps.null16", "d3d11.ps.garb16", "d3d11.ps.garb64", "d3d11.ps.null_out",
            "d3d11.q.null_desc", "d3d11.q.bad_type", "d3d11.q.ev_nullout", "d3d11.q.ev_ok", "d3d11.q.occ_ok",
            "d3d11.q.ev_datasz", "d3d11.q.ev_desc", "d3d11.q.ev_begin_end", "d3d11.q.ev_getdata_ok",
            "d3d11.q.ev_getdata_sz0", "d3d11.q.ev_getdata_small", "d3d11.q.ev_getdata_null"
        };
        for (size_t i = 0; i < CNT(sk); i++) emit_skip(sk[i], "no_dev");
    }

    safe_release(&ctx);
    safe_release(&dev);
}

int main(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);

    setvbuf(stdout, NULL, _IONBF, 0);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    install_noop_iph();
    drop_dangerous_privileges();

    printf("key\tret\tgle\textra\n");

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    g_pCoTaskMemFree      = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");

    int com_ok = 0;
    if (pCoInit && SUCCEEDED(pCoInit(NULL, 0 /*COINIT_MULTITHREADED*/))) {
        com_ok = 1;
    }

    probe_dwrite();
    probe_wic();
    probe_mf();
    probe_dxgi_d3d11();

    if (com_ok && pCoUninit) pCoUninit();
    fflush(stdout);
    return 0;
}
