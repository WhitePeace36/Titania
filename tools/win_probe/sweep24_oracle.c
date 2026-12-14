/*
 * sweep24_oracle.c - Sweep Pack 24: PDH, WevtApi/TDH, KTM/RestartManager/WER/
 *                    UserEnv/SLC, SetupAPI-INF/CfgMgr32/MSCMS, RPC-String/UUID/
 *                    NetAPI/MPR/Normaliz/SmartCard/WLAN/BT, and D3DCompiler/GLU
 *
 * Strictly OFFLINE, headless, and CI-safe (no interactive UI, no smartcard,
 * no Wi-Fi/BT hardware, no GPU required, isolated temp directory cleaned up
 * on exit, zero persistent system/WER/registry changes).
 *
 * Covers 6 deterministic Windows 11 10.0.26100 matrices (~530 probes):
 *   1. PDH (pdh.dll): query/counter lifecycle, Make/ParseCounterPath, Validate,
 *      PerfIndex/PerfName lookup, AddEnglishCounter/Collect/GetCounterInfo
 *   2. WevtApi & TDH (wevtapi.dll, tdh.dll): channel/publisher enums, channel
 *      config/properties, render context, EvtQuery errors, TdhEnumerateProviders,
 *      TdhGetEventInformation errors
 *   3. KTM, RestartManager, WER, UserEnv, SLC: CreateTransaction +
 *      CreateFileTransactedW commit/rollback, RmStartSession/Register/GetList/
 *      EndSession, WerRegisterMemoryBlock/SetFlags/GetFlags/RuntimeExcModule,
 *      UserEnv profile/envblock/expand, SLGetWindowsInformationDWORD
 *   4. SetupAPI-INF, CfgMgr32, MSCMS: deterministic .inf parsing, SetupDi class
 *      GUID/name & devinfo list, CM_Get_Version/Locate/Status/IDListSize,
 *      GetColorDirectory/StandardColorSpaceProfile/IsColorProfileValid
 *   5. RPC-String/UUID, NetAPI, MPR, Normaliz, SmartCard/WLAN/BT:
 *      RpcStringBinding/Binding/Uuid*, NetApiBuffer*, WNet*, NormalizeString /
 *      IsNormalizedString / Idn*, SCard/Wlan/Bluetooth headless probes
 *   6. D3DCompiler & GLU (d3dcompiler_47.dll, glu32.dll): D3DCreateBlob,
 *      D3DCompile (vs_4_0/ps_4_0/defines/errors), D3DDisassemble, D3DReflect,
 *      D3DStripShader, D3DGetBlobPart; gluErrorString/GetString/Project/UnProject
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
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

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define COM_VT(obj)  (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (verified against x64 & x86 SDK)
 * ========================================================================= */
typedef struct {
    LPWSTR szMachineName;
    LPWSTR szObjectName;
    LPWSTR szInstanceName;
    LPWSTR szParentInstance;
    DWORD  dwInstanceIndex;
    LPWSTR szCounterName;
} SW_PDH_COUNTER_PATH_ELEMENTS_W;

typedef struct {
    DWORD     dwLength;
    DWORD     dwType;
    DWORD     CVersion;
    DWORD     CStatus;
    LONG      lScale;
    LONG      lDefaultScale;
    DWORD_PTR dwUserData;
    DWORD_PTR dwQueryUserData;
    LPWSTR    szFullPath;
    union {
        struct {
            LPWSTR szMachineName;
            GUID   ObjectGUID;
            DWORD  dwItemId;
            LPWSTR szInstanceName;
        } DataItemPath;
        SW_PDH_COUNTER_PATH_ELEMENTS_W CounterPath;
    } u;
    LPWSTR    szExplainText;
    DWORD     DataBuffer[1];
} SW_PDH_COUNTER_INFO_W;

typedef struct {
    union {
        BOOL      BooleanVal;
        int8_t    SByteVal;
        int16_t   Int16Val;
        int32_t   Int32Val;
        int64_t   Int64Val;
        uint8_t   ByteVal;
        uint16_t  UInt16Val;
        uint32_t  UInt32Val;
        uint64_t  UInt64Val;
        LPCWSTR   StringVal;
        LPCSTR    AnsiStringVal;
    } u;
    DWORD Count;
    DWORD Type;
} SW_EVT_VARIANT;

typedef struct {
    DWORD ProviderCount;
    DWORD Reserved;
    struct {
        GUID  ProviderGuid;
        DWORD SchemaSource;
        DWORD ProviderNameOffset;
    } TraceProviderInfoArray[1];
} SW_PROVIDER_ENUMERATION_INFO;

typedef struct {
    DWORD    dwProcessId;
    FILETIME ProcessStartTime;
} SW_RM_UNIQUE_PROCESS;

typedef struct {
    SW_RM_UNIQUE_PROCESS Process;
    WCHAR                strAppName[256];
    WCHAR                strServiceShortName[64];
    DWORD                ApplicationType;
    ULONG                AppStatus;
    DWORD                TSSessionId;
    BOOL                 bRestartable;
} SW_RM_PROCESS_INFO;

typedef struct {
    PVOID Inf;
    PVOID CurrentInf;
    UINT  Section;
    UINT  Line;
} SW_INFCONTEXT;

typedef struct {
    DWORD dwSize;
} SW_BLUETOOTH_FIND_RADIO_PARAMS;

typedef struct {
    const char *Name;
    const char *Definition;
} SW_D3D_SHADER_MACRO;

typedef struct {
    UINT        Version;
    const char *Creator;
    UINT        Flags;
    UINT        ConstantBuffers;
    UINT        BoundResources;
    UINT        InputParameters;
    UINT        OutputParameters;
    UINT        InstructionCount;
    UINT        TempRegisterCount;
    UINT        TempArrayCount;
    UINT        DefCount;
    UINT        DclCount;
    UINT        TextureNormalInstructions;
    UINT        TextureLoadInstructions;
    UINT        TextureCompInstructions;
    UINT        TextureBiasInstructions;
    UINT        TextureGradientInstructions;
    UINT        FloatInstructionCount;
    UINT        IntInstructionCount;
    UINT        UintInstructionCount;
    UINT        StaticFlowControlCount;
    UINT        DynamicFlowControlCount;
    UINT        MacroInstructionCount;
    UINT        ArrayInstructionCount;
    UINT        CutInstructionCount;
    UINT        EmitInstructionCount;
    UINT        GSOutputTopology;
    UINT        GSMaxOutputVertexCount;
    UINT        InputPrimitive;
    UINT        PatchConstantParameters;
    UINT        cGSInstanceCount;
    UINT        cControlPoints;
    UINT        HSOutputPrimitive;
    UINT        HSPartitioning;
    UINT        TessellatorDomain;
    UINT        cBarrierInstructions;
    UINT        cInterlockedInstructions;
    UINT        cTextureStoreInstructions;
} SW_D3D11_SHADER_DESC;

_Static_assert(sizeof(SW_PDH_COUNTER_PATH_ELEMENTS_W) == (sizeof(void *) == 8 ? 48u : 24u), "PDH_CPE ABI");
_Static_assert(offsetof(SW_PDH_COUNTER_PATH_ELEMENTS_W, szCounterName) == (sizeof(void *) == 8 ? 40u : 20u), "PDH_CPE.cnt ABI");
_Static_assert(sizeof(SW_PDH_COUNTER_INFO_W) == (sizeof(void *) == 8 ? 112u : 72u), "PDH_CI ABI");
_Static_assert(offsetof(SW_PDH_COUNTER_INFO_W, szFullPath) == (sizeof(void *) == 8 ? 40u : 32u), "PDH_CI.path ABI");
_Static_assert(offsetof(SW_PDH_COUNTER_INFO_W, szExplainText) == (sizeof(void *) == 8 ? 96u : 64u), "PDH_CI.exp ABI");
_Static_assert(sizeof(SW_EVT_VARIANT) == 16u, "EVT_VARIANT ABI");
_Static_assert(sizeof(SW_PROVIDER_ENUMERATION_INFO) == 32u, "PROVIDER_ENUM_INFO ABI");
_Static_assert(sizeof(SW_RM_UNIQUE_PROCESS) == 12u, "RM_UNIQUE_PROCESS ABI");
_Static_assert(sizeof(SW_RM_PROCESS_INFO) == 668u, "RM_PROCESS_INFO ABI");
_Static_assert(offsetof(SW_RM_PROCESS_INFO, ApplicationType) == 652u, "RM_PI.AppType ABI");
_Static_assert(offsetof(SW_RM_PROCESS_INFO, bRestartable) == 664u, "RM_PI.bRestartable ABI");
_Static_assert(sizeof(SW_INFCONTEXT) == (sizeof(void *) == 8 ? 24u : 16u), "INFCONTEXT ABI");
_Static_assert(sizeof(SW_BLUETOOTH_FIND_RADIO_PARAMS) == 4u, "BT_FIND_RADIO_PARAMS ABI");
_Static_assert(sizeof(SW_D3D_SHADER_MACRO) == (sizeof(void *) == 8 ? 16u : 8u), "D3D_SHADER_MACRO ABI");
_Static_assert(sizeof(SW_D3D11_SHADER_DESC) == (sizeof(void *) == 8 ? 160u : 152u), "D3D11_SHADER_DESC ABI");
_Static_assert(offsetof(SW_D3D11_SHADER_DESC, InputParameters) == (sizeof(void *) == 8 ? 28u : 20u), "D3D11_SD.in ABI");
_Static_assert(offsetof(SW_D3D11_SHADER_DESC, OutputParameters) == (sizeof(void *) == 8 ? 32u : 24u), "D3D11_SD.out ABI");
_Static_assert(offsetof(SW_D3D11_SHADER_DESC, InstructionCount) == (sizeof(void *) == 8 ? 36u : 28u), "D3D11_SD.ins ABI");

/* =========================================================================
 * GUIDs (verified against Windows SDK headers)
 * ========================================================================= */
static const GUID SW_GUID_DEVCLASS_DISPLAY =
    { 0x4D36E968u, 0xE325u, 0x11CEu, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } };
static const GUID SW_GUID_BOGUS =
    { 0xDEADBEEFu, 0x1234u, 0x5678u, { 0x9A, 0xBC, 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x24 } };
static const GUID SW_IID_ID3D11ShaderReflection =
    { 0x8D536CA1u, 0x0CCAu, 0x4956u, { 0xA8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp-dir cleanup
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void *gpa2(const WCHAR *dll1, const WCHAR *dll2, const char *fn)
{
    void *p = gpa(dll1, fn);
    if (!p && dll2) p = gpa(dll2, fn);
    return p;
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
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_ptr_fn(const char *key, const void *p, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, p ? "NONNULL" : "NULL", gb, extra);
}

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_BOOL(k_, expr_) do { volatile BOOL _tb = FALSE; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tb = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_bool_fn((k_), _tb, _tg, "-"); probe_try_done(); } while (0)

#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

#define TRY_PTR(k_, expr_) do { void *volatile _tp = NULL; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tp = (void *)(uintptr_t)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_ptr_fn((k_), _tp, _tg, "-"); probe_try_done(); } while (0)

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void esc_astr(const char *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 5 < cap; i++) {
        unsigned c = (unsigned)(unsigned char)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\x%02x", c);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

static long long q1000(double v)
{
    double d = v * 1000.0;
    long long r = (d >= 0.0) ? (long long)(d + 0.5) : (long long)(d - 0.5);
    return (r == 0) ? 0LL : r;
}

static int wci_contains(const WCHAR *hay, const WCHAR *needle)
{
    if (!hay || !needle || !*needle) return 0;
    size_t nl = wcslen(needle);
    for (const WCHAR *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]) {
            WCHAR a = p[i], b = needle[i];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
            if (a != b) break;
            i++;
        }
        if (i == nl) return 1;
    }
    return 0;
}

static WCHAR g_tmpdir_w[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw24_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else {
                SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

static int file_exists_w(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES ? 1 : 0;
}

/* =========================================================================
 * Section 1: PDH (pdh.dll)
 * ========================================================================= */
static void probe_sec1_pdh(void)
{
    typedef LONG (WINAPI *fn_OpenQ)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_CloseQ)(HANDLE);
    typedef LONG (WINAPI *fn_MakePath)(SW_PDH_COUNTER_PATH_ELEMENTS_W *, LPWSTR, LPDWORD, DWORD);
    typedef LONG (WINAPI *fn_ParsePath)(LPCWSTR, SW_PDH_COUNTER_PATH_ELEMENTS_W *, LPDWORD, DWORD);
    typedef LONG (WINAPI *fn_Validate)(LPCWSTR);
    typedef LONG (WINAPI *fn_IdxByName)(LPCWSTR, LPCWSTR, LPDWORD);
    typedef LONG (WINAPI *fn_NameByIdx)(LPCWSTR, DWORD, LPWSTR, LPDWORD);
    typedef LONG (WINAPI *fn_AddEng)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_Collect)(HANDLE);
    typedef LONG (WINAPI *fn_GetInfo)(HANDLE, BOOLEAN, LPDWORD, SW_PDH_COUNTER_INFO_W *);
    typedef LONG (WINAPI *fn_RemCnt)(HANDLE);

    fn_OpenQ     pOpenQ  = (fn_OpenQ)gpa(L"pdh.dll", "PdhOpenQueryW");
    fn_CloseQ    pCloseQ = (fn_CloseQ)gpa(L"pdh.dll", "PdhCloseQuery");
    fn_MakePath  pMakeP  = (fn_MakePath)gpa(L"pdh.dll", "PdhMakeCounterPathW");
    fn_ParsePath pParseP = (fn_ParsePath)gpa(L"pdh.dll", "PdhParseCounterPathW");
    fn_Validate  pVal    = (fn_Validate)gpa(L"pdh.dll", "PdhValidatePathW");
    fn_IdxByName pIdxByN = (fn_IdxByName)gpa(L"pdh.dll", "PdhLookupPerfIndexByNameW");
    fn_NameByIdx pNameByI= (fn_NameByIdx)gpa(L"pdh.dll", "PdhLookupPerfNameByIndexW");
    fn_AddEng    pAddEng = (fn_AddEng)gpa(L"pdh.dll", "PdhAddEnglishCounterW");
    fn_Collect   pColl   = (fn_Collect)gpa(L"pdh.dll", "PdhCollectQueryData");
    fn_GetInfo   pInfo   = (fn_GetInfo)gpa(L"pdh.dll", "PdhGetCounterInfoW");
    fn_RemCnt    pRem    = (fn_RemCnt)gpa(L"pdh.dll", "PdhRemoveCounter");

    char ex[192], sb[128];
    LONG st;
    if (!pOpenQ || !pCloseQ) {
        emit("pdh.init", "SKIP", "-", "missing_pdh");
        return;
    }

    /* 1A. OpenQuery / CloseQuery */
    HANDLE hq = NULL;
    st = pOpenQ(NULL, 0, &hq);
    emit_u32_fn("pdh.openq.valid", (DWORD)st, GLE_SENTINEL, hq ? "NONNULL" : "NULL");
    TRY_U32("pdh.openq.null_out", (DWORD)pOpenQ(NULL, 0, NULL));
    TRY_U32("pdh.closeq.null", (DWORD)pCloseQ(NULL));
    TRY_U32("pdh.closeq.bad", (DWORD)pCloseQ((HANDLE)(uintptr_t)0xDEADu));

    /* 1B. MakeCounterPathW / ParseCounterPathW */
    if (pMakeP && pParseP) {
        WCHAR m_obj[] = L"Processor", m_inst[] = L"_Total", m_cnt[] = L"% Processor Time";
        WCHAR m_mach[] = L"TESTHOST", m_par[] = L"Parent0";
        SW_PDH_COUNTER_PATH_ELEMENTS_W el;
        memset(&el, 0, sizeof(el));
        el.szObjectName = m_obj; el.szInstanceName = m_inst; el.szCounterName = m_cnt; el.dwInstanceIndex = (DWORD)-1;

        WCHAR pbuf[256];
        DWORD cch = 0;
        st = pMakeP(&el, NULL, &cch, 0);
        snprintf(ex, sizeof(ex), "cch=%lu", (unsigned long)cch);
        emit_u32_fn("pdh.makepath.sizeq", (DWORD)st, GLE_SENTINEL, ex);

        cch = 4;
        st = pMakeP(&el, pbuf, &cch, 0);
        emit_u32_fn("pdh.makepath.short4", (DWORD)st, GLE_SENTINEL, "-");

        cch = 256; pbuf[0] = 0;
        st = pMakeP(&el, pbuf, &cch, 0);
        esc_wstr(pbuf, wcslen(pbuf), sb, sizeof(sb));
        emit_u32_fn("pdh.makepath.basic", (DWORD)st, GLE_SENTINEL, sb);

        /* Without instance (Memory\Available Bytes) */
        SW_PDH_COUNTER_PATH_ELEMENTS_W el2;
        WCHAR m_mem[] = L"Memory", m_avail[] = L"Available Bytes", m_star[] = L"*", m_intr[] = L"Interrupts/sec";
        memset(&el2, 0, sizeof(el2));
        el2.szObjectName = m_mem; el2.szCounterName = m_avail; el2.dwInstanceIndex = (DWORD)-1;
        cch = 256; pbuf[0] = 0;
        st = pMakeP(&el2, pbuf, &cch, 0);
        esc_wstr(pbuf, wcslen(pbuf), sb, sizeof(sb));
        emit_u32_fn("pdh.makepath.noinst", (DWORD)st, GLE_SENTINEL, sb);

        /* Wildcard instance */
        memset(&el2, 0, sizeof(el2));
        el2.szObjectName = m_obj; el2.szInstanceName = m_star; el2.szCounterName = m_intr; el2.dwInstanceIndex = (DWORD)-1;
        cch = 256; pbuf[0] = 0;
        st = pMakeP(&el2, pbuf, &cch, 0);
        esc_wstr(pbuf, wcslen(pbuf), sb, sizeof(sb));
        emit_u32_fn("pdh.makepath.wild", (DWORD)st, GLE_SENTINEL, sb);

        /* Missing object / counter */
        memset(&el2, 0, sizeof(el2));
        el2.szCounterName = m_avail;
        cch = 256;
        emit_u32_fn("pdh.makepath.noobj", (DWORD)pMakeP(&el2, pbuf, &cch, 0), GLE_SENTINEL, "-");
        memset(&el2, 0, sizeof(el2));
        el2.szObjectName = m_mem;
        cch = 256;
        emit_u32_fn("pdh.makepath.nocnt", (DWORD)pMakeP(&el2, pbuf, &cch, 0), GLE_SENTINEL, "-");

        /* With machine + parent + index */
        el.szMachineName = m_mach; el.szParentInstance = m_par; el.dwInstanceIndex = 2;
        cch = 256; pbuf[0] = 0;
        st = pMakeP(&el, pbuf, &cch, 0);
        esc_wstr(pbuf, wcslen(pbuf), sb, sizeof(sb));
        emit_u32_fn("pdh.makepath.full", (DWORD)st, GLE_SENTINEL, sb);

        /* Parse back */
        BYTE parse_buf[1024];
        DWORD psz = 0;
        st = pParseP(pbuf, NULL, &psz, 0);
        snprintf(ex, sizeof(ex), "sz_gt0=%d", psz > 0 ? 1 : 0);
        emit_u32_fn("pdh.parsepath.sizeq", (DWORD)st, GLE_SENTINEL, ex);

        psz = sizeof(parse_buf);
        memset(parse_buf, 0, sizeof(parse_buf));
        st = pParseP(pbuf, (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0);
        SW_PDH_COUNTER_PATH_ELEMENTS_W *pe = (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf;
        if (st == 0) {
            char sm[32], so[32], si[32], sp[32], sc[48];
            esc_wstr(pe->szMachineName, pe->szMachineName ? wcslen(pe->szMachineName) : 0, sm, sizeof(sm));
            esc_wstr(pe->szObjectName, pe->szObjectName ? wcslen(pe->szObjectName) : 0, so, sizeof(so));
            esc_wstr(pe->szInstanceName, pe->szInstanceName ? wcslen(pe->szInstanceName) : 0, si, sizeof(si));
            esc_wstr(pe->szParentInstance, pe->szParentInstance ? wcslen(pe->szParentInstance) : 0, sp, sizeof(sp));
            esc_wstr(pe->szCounterName, pe->szCounterName ? wcslen(pe->szCounterName) : 0, sc, sizeof(sc));
            snprintf(ex, sizeof(ex), "m=%s,o=%s,p=%s,i=%s#%lu,c=%s", sm, so, sp, si, (unsigned long)pe->dwInstanceIndex, sc);
            emit_u32_fn("pdh.parsepath.full", (DWORD)st, GLE_SENTINEL, ex);
        } else {
            emit_u32_fn("pdh.parsepath.full", (DWORD)st, GLE_SENTINEL, "-");
        }

        psz = 8;
        emit_u32_fn("pdh.parsepath.short8", (DWORD)pParseP(pbuf, (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0), GLE_SENTINEL, "-");
        psz = sizeof(parse_buf);
        emit_u32_fn("pdh.parsepath.invalid", (DWORD)pParseP(L"not_a_counter_path", (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0), GLE_SENTINEL, "-");
        psz = sizeof(parse_buf);
        memset(parse_buf, 0, sizeof(parse_buf));
        st = pParseP(L"\\Memory\\Available Bytes", (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0);
        pe = (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf;
        if (st == 0) {
            char so2[32], sc2[48];
            esc_wstr(pe->szObjectName, pe->szObjectName ? wcslen(pe->szObjectName) : 0, so2, sizeof(so2));
            esc_wstr(pe->szCounterName, pe->szCounterName ? wcslen(pe->szCounterName) : 0, sc2, sizeof(sc2));
            snprintf(ex, sizeof(ex), "o=%s,c=%s,inst=%s", so2, sc2, pe->szInstanceName ? "NONNULL" : "NULL");
            emit_u32_fn("pdh.parsepath.simple", (DWORD)st, GLE_SENTINEL, ex);
        } else {
            emit_u32_fn("pdh.parsepath.simple", (DWORD)st, GLE_SENTINEL, "-");
        }
        psz = sizeof(parse_buf);
        memset(parse_buf, 0, sizeof(parse_buf));
        st = pParseP(L"\\Processor(*)\\Interrupts/sec", (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0);
        pe = (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf;
        if (st == 0) {
            char si2[32];
            esc_wstr(pe->szInstanceName, pe->szInstanceName ? wcslen(pe->szInstanceName) : 0, si2, sizeof(si2));
            snprintf(ex, sizeof(ex), "inst=%s", si2);
            emit_u32_fn("pdh.parsepath.wild", (DWORD)st, GLE_SENTINEL, ex);
        } else {
            emit_u32_fn("pdh.parsepath.wild", (DWORD)st, GLE_SENTINEL, "-");
        }
        TRY_U32("pdh.makepath.null_el", (DWORD)pMakeP(NULL, pbuf, &cch, 0));
        TRY_U32("pdh.makepath.null_sz", (DWORD)pMakeP(&el, pbuf, NULL, 0));
        TRY_U32("pdh.parsepath.null_str", (DWORD)pParseP(NULL, (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, &psz, 0));
        TRY_U32("pdh.parsepath.null_sz", (DWORD)pParseP(pbuf, (SW_PDH_COUNTER_PATH_ELEMENTS_W *)parse_buf, NULL, 0));
    }

    /* 1C. ValidatePathW */
    if (pVal) {
        emit_u32_fn("pdh.validate.proc", (DWORD)pVal(L"\\Processor(_Total)\\% Processor Time"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.mem", (DWORD)pVal(L"\\Memory\\Available Bytes"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.sys", (DWORD)pVal(L"\\System\\Processes"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.wild", (DWORD)pVal(L"\\Processor(*)\\% Processor Time"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.bogus_obj", (DWORD)pVal(L"\\NoSuchObject24\\NoSuchCounter"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.bogus_cnt", (DWORD)pVal(L"\\Processor(_Total)\\NoSuchCounter24"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.malformed", (DWORD)pVal(L"not_a_path"), GLE_SENTINEL, "-");
        emit_u32_fn("pdh.validate.empty", (DWORD)pVal(L""), GLE_SENTINEL, "-");
        TRY_U32("pdh.validate.null", (DWORD)pVal(NULL));
    }

    /* 1D. PerfIndex / PerfName lookup */
    if (pIdxByN && pNameByI) {
        DWORD idx = 0xFFFFFFFFu;
        st = pIdxByN(NULL, L"Processor", &idx);
        snprintf(ex, sizeof(ex), "idx=%lu", (unsigned long)idx);
        emit_u32_fn("pdh.idxbyname.proc", (DWORD)st, GLE_SENTINEL, ex);

        idx = 0xFFFFFFFFu;
        st = pIdxByN(NULL, L"Memory", &idx);
        snprintf(ex, sizeof(ex), "idx=%lu", (unsigned long)idx);
        emit_u32_fn("pdh.idxbyname.mem", (DWORD)st, GLE_SENTINEL, ex);

        idx = 0xFFFFFFFFu;
        emit_u32_fn("pdh.idxbyname.missing", (DWORD)pIdxByN(NULL, L"__NoSuchPerfObj24__", &idx), GLE_SENTINEL, "-");
        TRY_U32("pdh.idxbyname.null_name", (DWORD)pIdxByN(NULL, NULL, &idx));
        TRY_U32("pdh.idxbyname.null_out", (DWORD)pIdxByN(NULL, L"Processor", NULL));

        WCHAR nbuf[128];
        DWORD cch = 128;
        st = pNameByI(NULL, 238, nbuf, &cch);
        esc_wstr(nbuf, st == 0 ? wcslen(nbuf) : 0, sb, sizeof(sb));
        emit_u32_fn("pdh.namebyidx.238", (DWORD)st, GLE_SENTINEL, st == 0 ? sb : "-");

        cch = 128;
        st = pNameByI(NULL, 4, nbuf, &cch);
        esc_wstr(nbuf, st == 0 ? wcslen(nbuf) : 0, sb, sizeof(sb));
        emit_u32_fn("pdh.namebyidx.4", (DWORD)st, GLE_SENTINEL, st == 0 ? sb : "-");

        cch = 128;
        st = pNameByI(NULL, 2, nbuf, &cch);
        esc_wstr(nbuf, st == 0 ? wcslen(nbuf) : 0, sb, sizeof(sb));
        emit_u32_fn("pdh.namebyidx.2", (DWORD)st, GLE_SENTINEL, st == 0 ? sb : "-");

        cch = 128;
        st = pNameByI(NULL, 6, nbuf, &cch);
        esc_wstr(nbuf, st == 0 ? wcslen(nbuf) : 0, sb, sizeof(sb));
        emit_u32_fn("pdh.namebyidx.6", (DWORD)st, GLE_SENTINEL, st == 0 ? sb : "-");

        cch = 128;
        st = pNameByI(NULL, 230, nbuf, &cch);
        esc_wstr(nbuf, st == 0 ? wcslen(nbuf) : 0, sb, sizeof(sb));
        emit_u32_fn("pdh.namebyidx.230", (DWORD)st, GLE_SENTINEL, st == 0 ? sb : "-");

        cch = 128;
        emit_u32_fn("pdh.namebyidx.0", (DWORD)pNameByI(NULL, 0, nbuf, &cch), GLE_SENTINEL, "-");

        cch = 2;
        emit_u32_fn("pdh.namebyidx.short2", (DWORD)pNameByI(NULL, 238, nbuf, &cch), GLE_SENTINEL, "-");
        cch = 128;
        emit_u32_fn("pdh.namebyidx.bad_idx", (DWORD)pNameByI(NULL, 9999999u, nbuf, &cch), GLE_SENTINEL, "-");
        TRY_U32("pdh.namebyidx.null_cch", (DWORD)pNameByI(NULL, 238, nbuf, NULL));
    }

    /* 1E. AddEnglishCounterW / CollectQueryData / GetCounterInfoW / RemoveCounter */
    if (hq && pAddEng && pColl && pInfo && pRem) {
        HANDLE hc = NULL;
        st = pAddEng(hq, L"\\Processor(_Total)\\% Processor Time", 0x1234u, &hc);
        emit_u32_fn("pdh.addeng.proc", (DWORD)st, GLE_SENTINEL, hc ? "NONNULL" : "NULL");

        HANDLE hc_bad = NULL;
        emit_u32_fn("pdh.addeng.bogus", (DWORD)pAddEng(hq, L"\\NoSuchObj24\\NoSuchCnt", 0, &hc_bad), GLE_SENTINEL, "-");
        if (hc_bad) pRem(hc_bad);
        TRY_U32("pdh.addeng.bad_q", (DWORD)pAddEng((HANDLE)(uintptr_t)0xDEADu, L"\\Processor(_Total)\\% Processor Time", 0, &hc_bad));
        TRY_U32("pdh.addeng.null_path", (DWORD)pAddEng(hq, NULL, 0, &hc_bad));
        TRY_U32("pdh.addeng.null_out", (DWORD)pAddEng(hq, L"\\Processor(_Total)\\% Processor Time", 0, NULL));

        if (st == 0 && hc) {
            emit_u32_fn("pdh.collect.valid", (DWORD)pColl(hq), GLE_SENTINEL, "-");
            TRY_U32("pdh.collect.null", (DWORD)pColl(NULL));
            TRY_U32("pdh.collect.bad", (DWORD)pColl((HANDLE)(uintptr_t)0xDEADu));

            DWORD isz = 0;
            st = pInfo(hc, FALSE, &isz, NULL);
            snprintf(ex, sizeof(ex), "sz_gt0=%d", isz > 0 ? 1 : 0);
            emit_u32_fn("pdh.info.sizeq", (DWORD)st, GLE_SENTINEL, ex);

            if (isz > 0 && isz < 65536) {
                SW_PDH_COUNTER_INFO_W *ci = (SW_PDH_COUNTER_INFO_W *)calloc(1, isz);
                if (ci) {
                    DWORD isz2 = isz;
                    st = pInfo(hc, FALSE, &isz2, ci);
                    snprintf(ex, sizeof(ex), "type=0x%lx,ud=0x%lx,has_proc=%d",
                             (unsigned long)ci->dwType, (unsigned long)ci->dwUserData,
                             wci_contains(ci->szFullPath, L"Processor Time"));
                    emit_u32_fn("pdh.info.valid", (DWORD)st, GLE_SENTINEL, ex);
                    free(ci);
                }
            }
            DWORD tiny = 4;
            BYTE b4[4];
            emit_u32_fn("pdh.info.short4", (DWORD)pInfo(hc, FALSE, &tiny, (SW_PDH_COUNTER_INFO_W *)b4), GLE_SENTINEL, "-");
            emit_u32_fn("pdh.info.null_h", (DWORD)pInfo(NULL, FALSE, &tiny, NULL), GLE_SENTINEL, "-");
            TRY_U32("pdh.info.null_sz", (DWORD)pInfo(hc, FALSE, NULL, NULL));

            emit_u32_fn("pdh.remcnt.valid", (DWORD)pRem(hc), GLE_SENTINEL, "-");
        }
        /* Formatted counter value on Memory\Available Bytes (single sample sufficient) */
        {
            typedef struct { DWORD CStatus; union { LONG lVal; double dVal; LONGLONG llVal; } u; } SW_PDH_FMT_VAL;
            typedef LONG (WINAPI *fn_GetFmt)(HANDLE, DWORD, LPDWORD, SW_PDH_FMT_VAL *);
            fn_GetFmt pFmt = (fn_GetFmt)gpa(L"pdh.dll", "PdhGetFormattedCounterValue");
            HANDLE hcm = NULL;
            if (pFmt && pAddEng(hq, L"\\Memory\\Available Bytes", 0, &hcm) == 0 && hcm) {
                pColl(hq);
                SW_PDH_FMT_VAL fv; DWORD ctype = 0;
                memset(&fv, 0, sizeof(fv));
                st = pFmt(hcm, 0x00000400u /* PDH_FMT_LARGE */, &ctype, &fv);
                snprintf(ex, sizeof(ex), "cst=0x%lx,gt0=%d", (unsigned long)fv.CStatus, fv.u.llVal > 0 ? 1 : 0);
                emit_u32_fn("pdh.fmtval.large", (DWORD)st, GLE_SENTINEL, ex);

                memset(&fv, 0, sizeof(fv));
                st = pFmt(hcm, 0x00000200u /* PDH_FMT_DOUBLE */, &ctype, &fv);
                snprintf(ex, sizeof(ex), "cst=0x%lx,gt0=%d", (unsigned long)fv.CStatus, fv.u.dVal > 0.0 ? 1 : 0);
                emit_u32_fn("pdh.fmtval.double", (DWORD)st, GLE_SENTINEL, ex);

                emit_u32_fn("pdh.fmtval.bad_fmt", (DWORD)pFmt(hcm, 0, &ctype, &fv), GLE_SENTINEL, "-");
                emit_u32_fn("pdh.fmtval.null_h", (DWORD)pFmt(NULL, 0x400u, &ctype, &fv), GLE_SENTINEL, "-");
                TRY_U32("pdh.fmtval.null_out", (DWORD)pFmt(hcm, 0x400u, &ctype, NULL));
                pRem(hcm);
            }
        }
        TRY_U32("pdh.remcnt.null", (DWORD)pRem(NULL));
        TRY_U32("pdh.remcnt.bad", (DWORD)pRem((HANDLE)(uintptr_t)0xDEADu));
    }
    if (hq) emit_u32_fn("pdh.closeq.valid", (DWORD)pCloseQ(hq), GLE_SENTINEL, "-");
}

/* =========================================================================
 * Section 2: WevtApi & TDH (wevtapi.dll, tdh.dll)
 * ========================================================================= */
static void probe_sec2_wevt_tdh(void)
{
    char ex[192];

    /* 2A. WevtApi */
    {
        typedef HANDLE (WINAPI *fn_OpenChEnum)(HANDLE, DWORD);
        typedef BOOL   (WINAPI *fn_NextCh)(HANDLE, DWORD, LPWSTR, PDWORD);
        typedef HANDLE (WINAPI *fn_OpenPubEnum)(HANDLE, DWORD);
        typedef BOOL   (WINAPI *fn_NextPub)(HANDLE, DWORD, LPWSTR, PDWORD);
        typedef HANDLE (WINAPI *fn_OpenChCfg)(HANDLE, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_GetChProp)(HANDLE, DWORD, DWORD, DWORD, SW_EVT_VARIANT *, PDWORD);
        typedef HANDLE (WINAPI *fn_CreateRC)(DWORD, LPCWSTR *, DWORD);
        typedef HANDLE (WINAPI *fn_EvtQuery)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_EvtClose)(HANDLE);

        fn_OpenChEnum  pOpenChE  = (fn_OpenChEnum)gpa(L"wevtapi.dll", "EvtOpenChannelEnum");
        fn_NextCh      pNextCh   = (fn_NextCh)gpa(L"wevtapi.dll", "EvtNextChannelPath");
        fn_OpenPubEnum pOpenPubE = (fn_OpenPubEnum)gpa(L"wevtapi.dll", "EvtOpenPublisherEnum");
        fn_NextPub     pNextPub  = (fn_NextPub)gpa(L"wevtapi.dll", "EvtNextPublisherId");
        fn_OpenChCfg   pOpenCfg  = (fn_OpenChCfg)gpa(L"wevtapi.dll", "EvtOpenChannelConfig");
        fn_GetChProp   pGetProp  = (fn_GetChProp)gpa(L"wevtapi.dll", "EvtGetChannelConfigProperty");
        fn_CreateRC    pCrRC     = (fn_CreateRC)gpa(L"wevtapi.dll", "EvtCreateRenderContext");
        fn_EvtQuery    pQuery    = (fn_EvtQuery)gpa(L"wevtapi.dll", "EvtQuery");
        fn_EvtClose    pClose    = (fn_EvtClose)gpa(L"wevtapi.dll", "EvtClose");

        if (pOpenChE && pNextCh && pClose) {
            SetLastError(GLE_SENTINEL);
            HANDLE he = pOpenChE(NULL, 0);
            DWORD gle = GetLastError();
            emit_ptr_fn("wevt.chenum.open", he, gle, "-");

            SetLastError(GLE_SENTINEL);
            HANDLE he_bad = pOpenChE(NULL, 0xFFFFu);
            gle = GetLastError();
            emit_ptr_fn("wevt.chenum.bad_flags", he_bad, gle, "-");
            if (he_bad) pClose(he_bad);

            if (he) {
                WCHAR cbuf[256];
                DWORD used = 0;
                SetLastError(GLE_SENTINEL);
                BOOL ok = pNextCh(he, 1, cbuf, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "used_gt1=%d", used > 1 ? 1 : 0);
                emit_bool_fn("wevt.chenum.short1", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pNextCh(he, 256, cbuf, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "gt0=%d", (ok && used > 1) ? 1 : 0);
                emit_bool_fn("wevt.chenum.next", ok, gle, ex);

                TRY_BOOL("wevt.chenum.null_used", pNextCh(he, 256, cbuf, NULL));
                emit_bool_fn("wevt.chenum.close", pClose(he), GLE_SENTINEL, "-");
            }
            TRY_BOOL("wevt.close.null", pClose(NULL));
            TRY_BOOL("wevt.close.bad", pClose((HANDLE)(uintptr_t)0xDEADu));
        }

        if (pOpenPubE && pNextPub && pClose) {
            SetLastError(GLE_SENTINEL);
            HANDLE hp = pOpenPubE(NULL, 0);
            DWORD gle = GetLastError();
            emit_ptr_fn("wevt.pubenum.open", hp, gle, "-");
            if (hp) {
                WCHAR pbuf[256];
                DWORD used = 0;
                SetLastError(GLE_SENTINEL);
                BOOL ok = pNextPub(hp, 1, pbuf, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "used_gt1=%d", used > 1 ? 1 : 0);
                emit_bool_fn("wevt.pubenum.short1", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pNextPub(hp, 256, pbuf, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "gt0=%d", (ok && used > 1) ? 1 : 0);
                emit_bool_fn("wevt.pubenum.next", ok, gle, ex);
                pClose(hp);
            }
        }

        if (pOpenCfg && pGetProp && pClose) {
            SetLastError(GLE_SENTINEL);
            HANDLE hcfg = pOpenCfg(NULL, L"Application", 0);
            DWORD gle = GetLastError();
            emit_ptr_fn("wevt.chcfg.open_app", hcfg, gle, "-");
            if (hcfg) {
                SW_EVT_VARIANT v;
                DWORD used = 0;
                memset(&v, 0, sizeof(v));
                SetLastError(GLE_SENTINEL);
                BOOL ok = pGetProp(hcfg, 0 /* EvtChannelConfigEnabled */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "vt=%lu,en=%d", (unsigned long)v.Type, v.u.BooleanVal ? 1 : 0);
                emit_bool_fn("wevt.chcfg.prop_enabled", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 0, 0, 0, NULL, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "used_ge16=%d", used >= 16 ? 1 : 0);
                emit_bool_fn("wevt.chcfg.prop_sizeq", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 1 /* EvtChannelConfigIsolation */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "vt=%lu,iso=%lu", (unsigned long)v.Type, (unsigned long)v.u.UInt32Val);
                emit_bool_fn("wevt.chcfg.prop_iso", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 2 /* EvtChannelConfigType */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "vt=%lu,type=%lu", (unsigned long)v.Type, (unsigned long)v.u.UInt32Val);
                emit_bool_fn("wevt.chcfg.prop_type", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 4 /* EvtChannelConfigClassicEventlog */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "vt=%lu,classic=%d", (unsigned long)v.Type, v.u.BooleanVal ? 1 : 0);
                emit_bool_fn("wevt.chcfg.prop_classic", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 8 /* EvtChannelLoggingConfigMaxSize */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "vt=%lu,gt0=%d", (unsigned long)v.Type, v.u.UInt64Val > 0 ? 1 : 0);
                emit_bool_fn("wevt.chcfg.prop_maxsize", ok, gle, ex);

                used = 0;
                SetLastError(GLE_SENTINEL);
                ok = pGetProp(hcfg, 999 /* bad prop */, 0, sizeof(v), &v, &used);
                gle = GetLastError();
                emit_bool_fn("wevt.chcfg.prop_bad", ok, gle, "-");
                pClose(hcfg);
            }
            SetLastError(GLE_SENTINEL);
            HANDLE hsys = pOpenCfg(NULL, L"System", 0);
            gle = GetLastError();
            emit_ptr_fn("wevt.chcfg.open_sys", hsys, gle, "-");
            if (hsys) pClose(hsys);

            SetLastError(GLE_SENTINEL);
            HANDLE hm = pOpenCfg(NULL, L"Titania_NoSuchChannel_24", 0);
            gle = GetLastError();
            emit_ptr_fn("wevt.chcfg.open_missing", hm, gle, "-");
            if (hm) pClose(hm);
            TRY_PTR("wevt.chcfg.open_null", pOpenCfg(NULL, NULL, 0));
        }

        if (pCrRC && pClose) {
            SetLastError(GLE_SENTINEL);
            HANDLE hrc = pCrRC(0, NULL, 1 /* EvtRenderContextSystem */);
            DWORD gle = GetLastError();
            emit_ptr_fn("wevt.rc.system", hrc, gle, "-");
            if (hrc) pClose(hrc);

            LPCWSTR xps[1] = { L"Event/System/EventID" };
            SetLastError(GLE_SENTINEL);
            hrc = pCrRC(1, xps, 0 /* EvtRenderContextValues */);
            gle = GetLastError();
            emit_ptr_fn("wevt.rc.values", hrc, gle, "-");
            if (hrc) pClose(hrc);

            SetLastError(GLE_SENTINEL);
            hrc = pCrRC(0, NULL, 2 /* EvtRenderContextUser */);
            gle = GetLastError();
            emit_ptr_fn("wevt.rc.user", hrc, gle, "-");
            if (hrc) pClose(hrc);

            SetLastError(GLE_SENTINEL);
            hrc = pCrRC(0, NULL, 0xFFFFu);
            gle = GetLastError();
            emit_ptr_fn("wevt.rc.bad_flags", hrc, gle, "-");
            if (hrc) pClose(hrc);

            SetLastError(GLE_SENTINEL);
            hrc = pCrRC(1, NULL, 0);
            gle = GetLastError();
            emit_ptr_fn("wevt.rc.null_paths", hrc, gle, "-");
            if (hrc) pClose(hrc);
        }

        if (pQuery && pClose) {
            SetLastError(GLE_SENTINEL);
            HANDLE hq = pQuery(NULL, L"Titania_NoSuchChannel_24", L"*", 1 /* EvtQueryChannelPath */);
            DWORD gle = GetLastError();
            emit_ptr_fn("wevt.query.bad_chan", hq, gle, "-");
            if (hq) pClose(hq);

            SetLastError(GLE_SENTINEL);
            hq = pQuery(NULL, L"Application", L"[[[invalid_xpath", 1);
            gle = GetLastError();
            emit_ptr_fn("wevt.query.bad_xpath", hq, gle, "-");
            if (hq) pClose(hq);

            SetLastError(GLE_SENTINEL);
            hq = pQuery(NULL, L"Application", L"*", 0xFFFFu);
            gle = GetLastError();
            emit_ptr_fn("wevt.query.bad_flags", hq, gle, "-");
            if (hq) pClose(hq);

            TRY_PTR("wevt.query.null_path", pQuery(NULL, NULL, L"*", 1));
        }
    }

    /* 2B. TDH (tdh.dll) */
    {
        typedef ULONG (WINAPI *fn_EnumProv)(SW_PROVIDER_ENUMERATION_INFO *, ULONG *);
        typedef ULONG (WINAPI *fn_GetEvInfo)(void *, ULONG, void *, void *, ULONG *);

        fn_EnumProv  pEnumP  = (fn_EnumProv)gpa(L"tdh.dll", "TdhEnumerateProviders");
        fn_GetEvInfo pEvInfo = (fn_GetEvInfo)gpa(L"tdh.dll", "TdhGetEventInformation");

        if (pEnumP) {
            ULONG sz = 0;
            ULONG rc = pEnumP(NULL, &sz);
            snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
            emit_u32_fn("tdh.enumprov.sizeq", rc, GLE_SENTINEL, ex);

            if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz < 16u * 1024u * 1024u) {
                SW_PROVIDER_ENUMERATION_INFO *buf = (SW_PROVIDER_ENUMERATION_INFO *)malloc(sz);
                if (buf) {
                    ULONG sz2 = sz;
                    rc = pEnumP(buf, &sz2);
                    snprintf(ex, sizeof(ex), "cnt_gt0=%d", (rc == 0 && buf->ProviderCount > 0) ? 1 : 0);
                    emit_u32_fn("tdh.enumprov.valid", rc, GLE_SENTINEL, ex);
                    free(buf);
                }
            }
            ULONG tiny = 4;
            BYTE b4[4];
            emit_u32_fn("tdh.enumprov.short4", pEnumP((SW_PROVIDER_ENUMERATION_INFO *)b4, &tiny), GLE_SENTINEL, "-");
            TRY_U32("tdh.enumprov.null_sz", pEnumP(NULL, NULL));
        }
        if (pEvInfo) {
            ULONG sz = 0;
            TRY_U32("tdh.evinfo.null_ev", pEvInfo(NULL, 0, NULL, NULL, &sz));
            BYTE dummy[128] = { 0 };
            TRY_U32("tdh.evinfo.null_sz", pEvInfo(dummy, 0, NULL, NULL, NULL));
            TRY_U32("tdh.evinfo.bad_ctx", pEvInfo(dummy, 1, NULL, NULL, &sz));
            sz = 0;
            TRY_U32("tdh.evinfo.zero_ev", pEvInfo(dummy, 0, NULL, NULL, &sz));
            BYTE outb[64] = { 0 }; sz = sizeof(outb);
            TRY_U32("tdh.evinfo.zero_ev_buf", pEvInfo(dummy, 0, NULL, outb, &sz));
        }
    }
}

/* =========================================================================
 * Section 3: KTM / RestartManager / WER / UserEnv / SLC
 * ========================================================================= */
static void probe_sec3_ktm_rm_wer_userenv_slc(void)
{
    char ex[192], sb[128];

    /* 3A. KTM (ktmw32.dll + CreateFileTransactedW) */
    {
        typedef HANDLE (WINAPI *fn_CreateTx)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
        typedef BOOL   (WINAPI *fn_GetTxInfo)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR);
        typedef BOOL   (WINAPI *fn_SetTxInfo)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
        typedef BOOL   (WINAPI *fn_CommitTx)(HANDLE);
        typedef BOOL   (WINAPI *fn_RollbackTx)(HANDLE);
        typedef HANDLE (WINAPI *fn_CreateFileTxW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);

        fn_CreateTx     pCrTx  = (fn_CreateTx)gpa(L"ktmw32.dll", "CreateTransaction");
        fn_GetTxInfo    pGetTx = (fn_GetTxInfo)gpa(L"ktmw32.dll", "GetTransactionInformation");
        fn_SetTxInfo    pSetTx = (fn_SetTxInfo)gpa(L"ktmw32.dll", "SetTransactionInformation");
        fn_CommitTx     pComTx = (fn_CommitTx)gpa(L"ktmw32.dll", "CommitTransaction");
        fn_RollbackTx   pRbTx  = (fn_RollbackTx)gpa(L"ktmw32.dll", "RollbackTransaction");
        fn_CreateFileTxW pCfTx = (fn_CreateFileTxW)gpa(L"kernel32.dll", "CreateFileTransactedW");

        if (pCrTx && pGetTx && pSetTx && pComTx && pRbTx) {
            WCHAR d1[] = L"Sw24Tx1", d2[] = L"Sw24Tx2", dbuf[64];
            SetLastError(GLE_SENTINEL);
            HANDLE htx = pCrTx(NULL, NULL, 0, 0, 0, 0, d1);
            DWORD gle = GetLastError();
            emit_ptr_fn("ktm.create.valid", htx != INVALID_HANDLE_VALUE ? htx : NULL, gle, "-");
            if (htx && htx != INVALID_HANDLE_VALUE) {
                DWORD outc = 0, isol = 0, isof = 0, tout = 0;
                memset(dbuf, 0, sizeof(dbuf));
                BOOL ok = pGetTx(htx, &outc, &isol, &isof, &tout, (DWORD)CNT(dbuf), dbuf);
                esc_wstr(dbuf, wcslen(dbuf), sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "outc=%lu,desc=%s", (unsigned long)outc, sb);
                emit_bool_fn("ktm.getinfo.init", ok, GLE_SENTINEL, ex);

                ok = pSetTx(htx, 0, 0, 5000, d2);
                emit_bool_fn("ktm.setinfo.valid", ok, GLE_SENTINEL, "-");

                outc = 0; tout = 0; memset(dbuf, 0, sizeof(dbuf));
                ok = pGetTx(htx, &outc, NULL, NULL, &tout, (DWORD)CNT(dbuf), dbuf);
                esc_wstr(dbuf, wcslen(dbuf), sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "outc=%lu,tout=%lu,desc=%s", (unsigned long)outc, (unsigned long)tout, sb);
                emit_bool_fn("ktm.getinfo.after_set", ok, GLE_SENTINEL, ex);

                emit_bool_fn("ktm.commit.valid", pComTx(htx), GLE_SENTINEL, "-");

                outc = 0;
                ok = pGetTx(htx, &outc, NULL, NULL, NULL, 0, NULL);
                snprintf(ex, sizeof(ex), "outc=%lu", (unsigned long)outc);
                emit_bool_fn("ktm.getinfo.after_commit", ok, GLE_SENTINEL, ex);

                /* Double commit / rollback after commit */
                SetLastError(GLE_SENTINEL);
                ok = pComTx(htx); gle = GetLastError();
                emit_bool_fn("ktm.commit.twice", ok, gle, "-");
                SetLastError(GLE_SENTINEL);
                ok = pRbTx(htx); gle = GetLastError();
                emit_bool_fn("ktm.rollback.after_commit", ok, gle, "-");
                CloseHandle(htx);
            }

            /* Pure rollback tx outcome check */
            {
                HANDLE htx2 = pCrTx(NULL, NULL, 0, 0, 0, 0, d2);
                if (htx2 && htx2 != INVALID_HANDLE_VALUE) {
                    emit_bool_fn("ktm.rb_only.rb", pRbTx(htx2), GLE_SENTINEL, "-");
                    DWORD outc = 0;
                    BOOL ok = pGetTx(htx2, &outc, NULL, NULL, NULL, 0, NULL);
                    snprintf(ex, sizeof(ex), "outc=%lu", (unsigned long)outc);
                    emit_bool_fn("ktm.rb_only.outcome", ok, GLE_SENTINEL, ex);
                    SetLastError(GLE_SENTINEL);
                    ok = pRbTx(htx2); gle = GetLastError();
                    emit_bool_fn("ktm.rb_only.twice", ok, gle, "-");
                    SetLastError(GLE_SENTINEL);
                    ok = pComTx(htx2); gle = GetLastError();
                    emit_bool_fn("ktm.rb_only.commit_after", ok, gle, "-");
                    CloseHandle(htx2);
                }
            }

            /* Transacted file rollback + commit */
            if (pCfTx) {
                WCHAR fp_rb[MAX_PATH], fp_cm[MAX_PATH];
                swprintf(fp_rb, MAX_PATH, L"%s\\tx_rb.txt", g_tmpdir_w);
                swprintf(fp_cm, MAX_PATH, L"%s\\tx_cm.txt", g_tmpdir_w);

                HANDLE htx_rb = pCrTx(NULL, NULL, 0, 0, 0, 0, d1);
                if (htx_rb && htx_rb != INVALID_HANDLE_VALUE) {
                    SetLastError(GLE_SENTINEL);
                    HANDLE hf = pCfTx(fp_rb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, htx_rb, NULL, NULL);
                    gle = GetLastError();
                    int ok_f = (hf != INVALID_HANDLE_VALUE) ? 1 : 0;
                    int vis_before = file_exists_w(fp_rb);
                    if (ok_f) {
                        DWORD wr = 0;
                        WriteFile(hf, "rb24", 4, &wr, NULL);
                        CloseHandle(hf);
                    }
                    BOOL rb_ok = pRbTx(htx_rb);
                    int vis_after = file_exists_w(fp_rb);
                    snprintf(ex, sizeof(ex), "f=%d,vis_pre=%d,rb=%d,vis_post=%d", ok_f, vis_before, rb_ok ? 1 : 0, vis_after);
                    emit_bool_fn("ktm.txfile.rollback", ok_f && rb_ok && !vis_after, gle, ex);
                    CloseHandle(htx_rb);
                    DeleteFileW(fp_rb);
                }

                HANDLE htx_cm = pCrTx(NULL, NULL, 0, 0, 0, 0, d1);
                if (htx_cm && htx_cm != INVALID_HANDLE_VALUE) {
                    SetLastError(GLE_SENTINEL);
                    HANDLE hf = pCfTx(fp_cm, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, htx_cm, NULL, NULL);
                    gle = GetLastError();
                    int ok_f = (hf != INVALID_HANDLE_VALUE) ? 1 : 0;
                    if (ok_f) {
                        DWORD wr = 0;
                        WriteFile(hf, "cm24", 4, &wr, NULL);
                        CloseHandle(hf);
                    }
                    BOOL cm_ok = pComTx(htx_cm);
                    int vis_after = file_exists_w(fp_cm);
                    snprintf(ex, sizeof(ex), "f=%d,cm=%d,vis_post=%d", ok_f, cm_ok ? 1 : 0, vis_after);
                    emit_bool_fn("ktm.txfile.commit", ok_f && cm_ok && vis_after, gle, ex);
                    CloseHandle(htx_cm);
                    DeleteFileW(fp_cm);
                }
            }

            /* Bad handle probes */
            DWORD outc = 0;
            TRY_BOOL("ktm.getinfo.null", pGetTx(NULL, &outc, NULL, NULL, NULL, 0, NULL));
            TRY_BOOL("ktm.getinfo.invalid", pGetTx(INVALID_HANDLE_VALUE, &outc, NULL, NULL, NULL, 0, NULL));
            TRY_BOOL("ktm.commit.null", pComTx(NULL));
            TRY_BOOL("ktm.commit.invalid", pComTx(INVALID_HANDLE_VALUE));
            TRY_BOOL("ktm.rollback.null", pRbTx(NULL));
            TRY_BOOL("ktm.rollback.invalid", pRbTx(INVALID_HANDLE_VALUE));
        }
    }

    /* 3B. RestartManager (rstrtmgr.dll) */
    {
        typedef DWORD (WINAPI *fn_RmStart)(DWORD *, DWORD, WCHAR *);
        typedef DWORD (WINAPI *fn_RmReg)(DWORD, UINT, LPCWSTR *, UINT, SW_RM_UNIQUE_PROCESS *, UINT, LPCWSTR *);
        typedef DWORD (WINAPI *fn_RmList)(DWORD, UINT *, UINT *, SW_RM_PROCESS_INFO *, LPDWORD);
        typedef DWORD (WINAPI *fn_RmEnd)(DWORD);

        fn_RmStart pStart = (fn_RmStart)gpa(L"rstrtmgr.dll", "RmStartSession");
        fn_RmReg   pReg   = (fn_RmReg)gpa(L"rstrtmgr.dll", "RmRegisterResources");
        fn_RmList  pList  = (fn_RmList)gpa(L"rstrtmgr.dll", "RmGetList");
        fn_RmEnd   pEnd   = (fn_RmEnd)gpa(L"rstrtmgr.dll", "RmEndSession");

        if (pStart && pReg && pList && pEnd) {
            WCHAR rm_f[MAX_PATH];
            swprintf(rm_f, MAX_PATH, L"%s\\rm_res.txt", g_tmpdir_w);
            write_file_bytes_w(rm_f, "rm24", 4);

            DWORD sess = 0xFFFFFFFFu, sess_bad = 0;
            WCHAR key[64] = { 0 }, key_bad[64] = { 0 };
            DWORD rc = pStart(&sess, 0, key);
            snprintf(ex, sizeof(ex), "key_nz=%d", key[0] != 0 ? 1 : 0);
            emit_u32_fn("rm.start.valid", rc, GLE_SENTINEL, ex);

            emit_u32_fn("rm.start.bad_flags", pStart(&sess_bad, 1, key_bad), GLE_SENTINEL, "-");
            TRY_U32("rm.start.null_sess", pStart(NULL, 0, key_bad));
            TRY_U32("rm.start.null_key", pStart(&sess_bad, 0, NULL));

            if (rc == 0) {
                LPCWSTR files[1] = { rm_f };
                WCHAR rm_miss[MAX_PATH];
                swprintf(rm_miss, MAX_PATH, L"%s\\rm_no_such_24.txt", g_tmpdir_w);
                LPCWSTR files_m[1] = { rm_miss };
                emit_u32_fn("rm.reg.file", pReg(sess, 1, files, 0, NULL, 0, NULL), GLE_SENTINEL, "-");
                emit_u32_fn("rm.reg.missing_file", pReg(sess, 1, files_m, 0, NULL, 0, NULL), GLE_SENTINEL, "-");
                emit_u32_fn("rm.reg.empty", pReg(sess, 0, NULL, 0, NULL, 0, NULL), GLE_SENTINEL, "-");

                UINT need = 99, cnt = 0;
                DWORD reasons = 0xDEADu;
                DWORD lrc = pList(sess, &need, &cnt, NULL, &reasons);
                snprintf(ex, sizeof(ex), "need=%u,cnt=%u,reas=0x%lx", need, cnt, (unsigned long)reasons);
                emit_u32_fn("rm.list.valid", lrc, GLE_SENTINEL, ex);

                TRY_U32("rm.list.null_need", pList(sess, NULL, &cnt, NULL, &reasons));
                TRY_U32("rm.list.null_reas", pList(sess, &need, &cnt, NULL, NULL));
                emit_u32_fn("rm.end.valid", pEnd(sess), GLE_SENTINEL, "-");
                emit_u32_fn("rm.end.twice", pEnd(sess), GLE_SENTINEL, "-");
            }
            emit_u32_fn("rm.reg.bad_sess", pReg(0xDEADu, 0, NULL, 0, NULL, 0, NULL), GLE_SENTINEL, "-");
            UINT n2 = 0, c2 = 0; DWORD r2 = 0;
            emit_u32_fn("rm.list.bad_sess", pList(0xDEADu, &n2, &c2, NULL, &r2), GLE_SENTINEL, "-");
            emit_u32_fn("rm.end.bad_sess", pEnd(0xDEADu), GLE_SENTINEL, "-");
            DeleteFileW(rm_f);
        }
    }

    /* 3C. WER (kernel32.dll / wer.dll) */
    {
        typedef HRESULT (WINAPI *fn_WerRegMem)(PVOID, DWORD);
        typedef HRESULT (WINAPI *fn_WerUnregMem)(PVOID);
        typedef HRESULT (WINAPI *fn_WerSetF)(DWORD);
        typedef HRESULT (WINAPI *fn_WerGetF)(HANDLE, PDWORD);
        typedef HRESULT (WINAPI *fn_WerRegMod)(PCWSTR, PVOID);
        typedef HRESULT (WINAPI *fn_WerUnregMod)(PCWSTR, PVOID);

        fn_WerRegMem   pRegM   = (fn_WerRegMem)gpa2(L"kernel32.dll", L"wer.dll", "WerRegisterMemoryBlock");
        fn_WerUnregMem pUnregM = (fn_WerUnregMem)gpa2(L"kernel32.dll", L"wer.dll", "WerUnregisterMemoryBlock");
        fn_WerSetF     pSetF   = (fn_WerSetF)gpa2(L"kernel32.dll", L"wer.dll", "WerSetFlags");
        fn_WerGetF     pGetF   = (fn_WerGetF)gpa2(L"kernel32.dll", L"wer.dll", "WerGetFlags");
        fn_WerRegMod   pRegMod = (fn_WerRegMod)gpa2(L"kernel32.dll", L"wer.dll", "WerRegisterRuntimeExceptionModule");
        fn_WerUnregMod pUnrMod = (fn_WerUnregMod)gpa2(L"kernel32.dll", L"wer.dll", "WerUnregisterRuntimeExceptionModule");

        static BYTE wer_blk[64] = { 0 };
        static BYTE wer_blk2[32] = { 0 };
        if (pRegM && pUnregM) {
            emit_hr("wer.mem.reg_valid", pRegM(wer_blk, sizeof(wer_blk)), "-");
            emit_hr("wer.mem.reg_dup", pRegM(wer_blk, sizeof(wer_blk)), "-");
            emit_hr("wer.mem.reg_second", pRegM(wer_blk2, sizeof(wer_blk2)), "-");
            emit_hr("wer.mem.reg_zero", pRegM(wer_blk, 0), "-");
            TRY_HR("wer.mem.reg_null", pRegM(NULL, 64));
            emit_hr("wer.mem.reg_huge", pRegM(wer_blk, 0x7FFFFFFFu), "-");
            emit_hr("wer.mem.unreg_valid", pUnregM(wer_blk), "-");
            emit_hr("wer.mem.unreg_second", pUnregM(wer_blk2), "-");
            emit_hr("wer.mem.unreg_twice", pUnregM(wer_blk), "-");
            TRY_HR("wer.mem.unreg_null", pUnregM(NULL));
        }
        if (pSetF && pGetF) {
            DWORD orig = 0, cur = 0;
            HRESULT hr_orig = pGetF(GetCurrentProcess(), &orig);
            emit_hr("wer.flags.get_orig", hr_orig, "-");
            emit_hr("wer.flags.set_noui", pSetF(32 /* WER_FAULT_REPORTING_NO_UI */), "-");
            HRESULT hr_cur = pGetF(GetCurrentProcess(), &cur);
            snprintf(ex, sizeof(ex), "flags=0x%lx", (unsigned long)cur);
            emit_hr("wer.flags.get_after", hr_cur, ex);
            emit_hr("wer.flags.set_noheap", pSetF(1 | 32), "-");
            hr_cur = pGetF(GetCurrentProcess(), &cur);
            snprintf(ex, sizeof(ex), "flags=0x%lx", (unsigned long)cur);
            emit_hr("wer.flags.get_noheap", hr_cur, ex);
            pSetF(orig); /* restore */
            emit_hr("wer.flags.get_badproc", pGetF((HANDLE)(uintptr_t)0xDEADu, &cur), "-");
            TRY_HR("wer.flags.get_null", pGetF(GetCurrentProcess(), NULL));
        }
        if (pRegMod) {
            TRY_HR("wer.mod.reg_null", pRegMod(NULL, NULL));
            emit_hr("wer.mod.reg_empty", pRegMod(L"", NULL), "-");
            HRESULT hrm = pRegMod(L"C:\\__no_such_wer_mod_24__.dll", NULL);
            emit_hr("wer.mod.reg_missing", hrm, "-");
            if (SUCCEEDED(hrm) && pUnrMod) pUnrMod(L"C:\\__no_such_wer_mod_24__.dll", NULL);
        }
    }

    /* 3D. UserEnv (userenv.dll) */
    {
        typedef BOOL (WINAPI *fn_OpenPT)(HANDLE, DWORD, PHANDLE);
        typedef BOOL (WINAPI *fn_GetDir)(LPWSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_GetUserDir)(HANDLE, LPWSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_CreateEnv)(LPVOID *, HANDLE, BOOL);
        typedef BOOL (WINAPI *fn_DestroyEnv)(LPVOID);
        typedef BOOL (WINAPI *fn_ExpandUser)(HANDLE, LPCWSTR, LPWSTR, DWORD);

        fn_OpenPT    pOpenPT  = (fn_OpenPT)gpa(L"advapi32.dll", "OpenProcessToken");
        fn_GetDir    pProfDir = (fn_GetDir)gpa(L"userenv.dll", "GetProfilesDirectoryW");
        fn_GetDir    pAllDir  = (fn_GetDir)gpa(L"userenv.dll", "GetAllUsersProfileDirectoryW");
        fn_GetUserDir pUsrDir = (fn_GetUserDir)gpa(L"userenv.dll", "GetUserProfileDirectoryW");
        fn_CreateEnv pCrEnv   = (fn_CreateEnv)gpa(L"userenv.dll", "CreateEnvironmentBlock");
        fn_DestroyEnv pDesEnv = (fn_DestroyEnv)gpa(L"userenv.dll", "DestroyEnvironmentBlock");
        fn_ExpandUser pExpU   = (fn_ExpandUser)gpa(L"userenv.dll", "ExpandEnvironmentStringsForUserW");

        WCHAR pbuf[MAX_PATH];
        DWORD cch, gle;
        BOOL ok;

        if (pProfDir) {
            cch = 0; SetLastError(GLE_SENTINEL);
            ok = pProfDir(NULL, &cch); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d", cch > 0 ? 1 : 0);
            emit_bool_fn("uenv.profdir.sizeq", ok, gle, ex);

            cch = MAX_PATH; SetLastError(GLE_SENTINEL);
            ok = pProfDir(pbuf, &cch); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d,colon=%d", cch > 0 ? 1 : 0, (ok && pbuf[1] == L':') ? 1 : 0);
            emit_bool_fn("uenv.profdir.valid", ok, gle, ex);
            TRY_BOOL("uenv.profdir.null_cch", pProfDir(pbuf, NULL));
        }

        if (pAllDir) {
            cch = 0; SetLastError(GLE_SENTINEL);
            ok = pAllDir(NULL, &cch); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d", cch > 0 ? 1 : 0);
            emit_bool_fn("uenv.alldir.sizeq", ok, gle, ex);

            cch = MAX_PATH; SetLastError(GLE_SENTINEL);
            ok = pAllDir(pbuf, &cch); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d,colon=%d", cch > 0 ? 1 : 0, (ok && pbuf[1] == L':') ? 1 : 0);
            emit_bool_fn("uenv.alldir.valid", ok, gle, ex);
            TRY_BOOL("uenv.alldir.null_cch", pAllDir(pbuf, NULL));
        }

        HANDLE htok = NULL;
        if (pOpenPT) pOpenPT(GetCurrentProcess(), TOKEN_QUERY, &htok);

        if (pUsrDir) {
            if (htok) {
                cch = 0; SetLastError(GLE_SENTINEL);
                ok = pUsrDir(htok, NULL, &cch); gle = GetLastError();
                snprintf(ex, sizeof(ex), "len_gt0=%d", cch > 0 ? 1 : 0);
                emit_bool_fn("uenv.usrdir.sizeq", ok, gle, ex);

                cch = MAX_PATH; SetLastError(GLE_SENTINEL);
                ok = pUsrDir(htok, pbuf, &cch); gle = GetLastError();
                snprintf(ex, sizeof(ex), "len_gt0=%d,colon=%d", cch > 0 ? 1 : 0, (ok && pbuf[1] == L':') ? 1 : 0);
                emit_bool_fn("uenv.usrdir.valid", ok, gle, ex);
            }
            cch = MAX_PATH;
            TRY_BOOL("uenv.usrdir.null_tok", pUsrDir(NULL, pbuf, &cch));
            TRY_BOOL("uenv.usrdir.null_cch", pUsrDir(htok, pbuf, NULL));
        }

        if (pCrEnv && pDesEnv) {
            LPVOID env = NULL;
            SetLastError(GLE_SENTINEL);
            ok = pCrEnv(&env, htok, FALSE); gle = GetLastError();
            int has_eq = (ok && env && wcschr((const WCHAR *)env, L'=') != NULL) ? 1 : 0;
            snprintf(ex, sizeof(ex), "env=%s,eq=%d", env ? "NONNULL" : "NULL", has_eq);
            emit_bool_fn("uenv.envblk.create", ok, gle, ex);
            if (env) emit_bool_fn("uenv.envblk.destroy", pDesEnv(env), GLE_SENTINEL, "-");
            TRY_BOOL("uenv.envblk.create_null", pCrEnv(NULL, htok, FALSE));
            TRY_BOOL("uenv.envblk.destroy_null", pDesEnv(NULL));
        }

        if (pExpU) {
            WCHAR ebuf[MAX_PATH];
            SetLastError(GLE_SENTINEL);
            ok = pExpU(htok, L"Literal_Sw24", ebuf, MAX_PATH); gle = GetLastError();
            esc_wstr(ebuf, ok ? wcslen(ebuf) : 0, sb, sizeof(sb));
            emit_bool_fn("uenv.expand.literal", ok, gle, sb);

            SetLastError(GLE_SENTINEL);
            ok = pExpU(htok, L"%SystemRoot%", ebuf, MAX_PATH); gle = GetLastError();
            snprintf(ex, sizeof(ex), "changed=%d", (ok && wcscmp(ebuf, L"%SystemRoot%") != 0) ? 1 : 0);
            emit_bool_fn("uenv.expand.sysroot", ok, gle, ex);

            SetLastError(GLE_SENTINEL);
            ok = pExpU(htok, L"%TITANIA_NO_SUCH_VAR_24%", ebuf, MAX_PATH); gle = GetLastError();
            esc_wstr(ebuf, ok ? wcslen(ebuf) : 0, sb, sizeof(sb));
            emit_bool_fn("uenv.expand.unknown", ok, gle, sb);

            SetLastError(GLE_SENTINEL);
            ok = pExpU(NULL, L"NullTok_Sw24", ebuf, MAX_PATH); gle = GetLastError();
            esc_wstr(ebuf, ok ? wcslen(ebuf) : 0, sb, sizeof(sb));
            emit_bool_fn("uenv.expand.null_tok", ok, gle, sb);

            SetLastError(GLE_SENTINEL);
            ok = pExpU(htok, L"", ebuf, MAX_PATH); gle = GetLastError();
            snprintf(ex, sizeof(ex), "empty=%d", (ok && ebuf[0] == 0) ? 1 : 0);
            emit_bool_fn("uenv.expand.empty", ok, gle, ex);

            SetLastError(GLE_SENTINEL);
            ok = pExpU(htok, L"TooLongStringForTinyBuf", ebuf, 4); gle = GetLastError();
            emit_bool_fn("uenv.expand.tiny4", ok, gle, "-");

            TRY_BOOL("uenv.expand.null_src", pExpU(htok, NULL, ebuf, MAX_PATH));
            TRY_BOOL("uenv.expand.null_dst", pExpU(htok, L"A", NULL, 10));
        }
        if (htok) CloseHandle(htok);
    }

    /* 3E. SLC (slc.dll) */
    {
        typedef HRESULT (WINAPI *fn_SLGetDW)(PCWSTR, DWORD *);
        fn_SLGetDW pSL = (fn_SLGetDW)gpa(L"slc.dll", "SLGetWindowsInformationDWORD");
        if (pSL) {
            DWORD val = 0xDEADu;
            HRESULT hr = pSL(L"Kernel-ProductInfo", &val);
            snprintf(ex, sizeof(ex), "nz=%d", (SUCCEEDED(hr) && val != 0) ? 1 : 0);
            emit_hr("slc.getdw.prodinfo", hr, ex);

            val = 0xDEADu;
            emit_hr("slc.getdw.unknown", pSL(L"Titania-NoSuchPolicy-24", &val), "-");
            emit_hr("slc.getdw.empty", pSL(L"", &val), "-");
            TRY_HR("slc.getdw.null_name", pSL(NULL, &val));
            TRY_HR("slc.getdw.null_val", pSL(L"Kernel-ProductInfo", NULL));
        }
    }
}

/* =========================================================================
 * Section 4: SetupAPI-INF / CfgMgr32 / MSCMS
 * ========================================================================= */
static void probe_sec4_setup_cm_mscms(void)
{
    char ex[192], sb[128];

    /* 4A. SetupAPI INF parser */
    {
        typedef HANDLE (WINAPI *fn_OpenInfW)(LPCWSTR, LPCWSTR, DWORD, PUINT);
        typedef void   (WINAPI *fn_CloseInf)(HANDLE);
        typedef LONG   (WINAPI *fn_LineCntW)(HANDLE, LPCWSTR);
        typedef BOOL   (WINAPI *fn_FindFirstW)(HANDLE, LPCWSTR, LPCWSTR, SW_INFCONTEXT *);
        typedef BOOL   (WINAPI *fn_FindNext)(SW_INFCONTEXT *, SW_INFCONTEXT *);
        typedef DWORD  (WINAPI *fn_FieldCnt)(SW_INFCONTEXT *);
        typedef BOOL   (WINAPI *fn_StrFieldW)(SW_INFCONTEXT *, DWORD, LPWSTR, DWORD, PDWORD);
        typedef BOOL   (WINAPI *fn_IntField)(SW_INFCONTEXT *, DWORD, PINT);
        typedef BOOL   (WINAPI *fn_LineTextW)(SW_INFCONTEXT *, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, DWORD, PDWORD);

        fn_OpenInfW   pOpenInf  = (fn_OpenInfW)gpa(L"setupapi.dll", "SetupOpenInfFileW");
        fn_CloseInf   pCloseInf = (fn_CloseInf)gpa(L"setupapi.dll", "SetupCloseInfFile");
        fn_LineCntW   pLineCnt  = (fn_LineCntW)gpa(L"setupapi.dll", "SetupGetLineCountW");
        fn_FindFirstW pFirst    = (fn_FindFirstW)gpa(L"setupapi.dll", "SetupFindFirstLineW");
        fn_FindNext   pNext     = (fn_FindNext)gpa(L"setupapi.dll", "SetupFindNextLine");
        fn_FieldCnt   pFldCnt   = (fn_FieldCnt)gpa(L"setupapi.dll", "SetupGetFieldCount");
        fn_StrFieldW  pStrFld   = (fn_StrFieldW)gpa(L"setupapi.dll", "SetupGetStringFieldW");
        fn_IntField   pIntFld   = (fn_IntField)gpa(L"setupapi.dll", "SetupGetIntField");
        fn_LineTextW  pLineTxt  = (fn_LineTextW)gpa(L"setupapi.dll", "SetupGetLineTextW");

        if (pOpenInf && pCloseInf && pLineCnt && pFirst && pNext && pFldCnt && pStrFld && pIntFld && pLineTxt) {
            WCHAR inf_ok[MAX_PATH], inf_bad[MAX_PATH], inf_miss[MAX_PATH];
            swprintf(inf_ok, MAX_PATH, L"%s\\sw24_ok.inf", g_tmpdir_w);
            swprintf(inf_bad, MAX_PATH, L"%s\\sw24_bad.inf", g_tmpdir_w);
            swprintf(inf_miss, MAX_PATH, L"%s\\sw24_missing.inf", g_tmpdir_w);

            static const char ok_txt[] =
                "[Version]\r\n"
                "Signature=\"$Windows NT$\"\r\n"
                "[TestSec]\r\n"
                "Key1=Alpha,42,\"Hello World\"\r\n"
                "Key2=Beta,-7,0x2A\r\n"
                "Key3=OnlyOne\r\n"
                "Key1=SecondMatch\r\n";
            static const char bad_txt[] = "[NoVersionHere]\r\nFoo=Bar\r\n";
            write_file_bytes_w(inf_ok, ok_txt, (DWORD)(sizeof(ok_txt) - 1));
            write_file_bytes_w(inf_bad, bad_txt, (DWORD)(sizeof(bad_txt) - 1));

            UINT errline = 0;
            SetLastError(GLE_SENTINEL);
            HANDLE hinf = pOpenInf(inf_ok, NULL, 2 /* INF_STYLE_WIN4 */, &errline);
            DWORD gle = GetLastError();
            emit_ptr_fn("inf.open.valid", hinf != INVALID_HANDLE_VALUE ? hinf : NULL, gle, "-");

            errline = 0; SetLastError(GLE_SENTINEL);
            HANDLE hbad = pOpenInf(inf_bad, NULL, 2, &errline);
            gle = GetLastError();
            emit_ptr_fn("inf.open.no_ver", hbad != INVALID_HANDLE_VALUE ? hbad : NULL, gle, "-");
            if (hbad != INVALID_HANDLE_VALUE) pCloseInf(hbad);

            errline = 0; SetLastError(GLE_SENTINEL);
            HANDLE hold = pOpenInf(inf_bad, NULL, 1 /* INF_STYLE_OLDNT */, &errline);
            gle = GetLastError();
            emit_ptr_fn("inf.open.oldnt", hold != INVALID_HANDLE_VALUE ? hold : NULL, gle, "-");
            if (hold != INVALID_HANDLE_VALUE) pCloseInf(hold);

            errline = 0; SetLastError(GLE_SENTINEL);
            HANDLE hmis = pOpenInf(inf_miss, NULL, 2, &errline);
            gle = GetLastError();
            emit_ptr_fn("inf.open.missing", hmis != INVALID_HANDLE_VALUE ? hmis : NULL, gle, "-");
            if (hmis != INVALID_HANDLE_VALUE) pCloseInf(hmis);

            TRY_PTR("inf.open.null", pOpenInf(NULL, NULL, 2, &errline) != INVALID_HANDLE_VALUE ? (void *)1 : NULL);

            if (hinf != INVALID_HANDLE_VALUE) {
                emit_int_fn("inf.linecnt.testsec", pLineCnt(hinf, L"TestSec"), GLE_SENTINEL, "-");
                emit_int_fn("inf.linecnt.version", pLineCnt(hinf, L"Version"), GLE_SENTINEL, "-");
                emit_int_fn("inf.linecnt.missing", pLineCnt(hinf, L"NoSuchSec"), GLE_SENTINEL, "-");

                SW_INFCONTEXT ctx, ctx2;
                memset(&ctx, 0, sizeof(ctx));
                SetLastError(GLE_SENTINEL);
                BOOL ok = pFirst(hinf, L"TestSec", L"Key1", &ctx);
                gle = GetLastError();
                emit_bool_fn("inf.first.key1", ok, gle, "-");

                if (ok) {
                    emit_u32_fn("inf.fldcnt.key1", pFldCnt(&ctx), GLE_SENTINEL, "-");

                    WCHAR wb[128]; DWORD req = 0;
                    for (DWORD fi = 0; fi <= 4; fi++) {
                        wb[0] = 0; req = 0;
                        SetLastError(GLE_SENTINEL);
                        BOOL fok = pStrFld(&ctx, fi, wb, 128, &req);
                        gle = GetLastError();
                        esc_wstr(wb, fok ? wcslen(wb) : 0, sb, sizeof(sb));
                        char key[48];
                        snprintf(key, sizeof(key), "inf.strfld.k1_%lu", (unsigned long)fi);
                        snprintf(ex, sizeof(ex), "req=%lu,s=%s", (unsigned long)req, fok ? sb : "-");
                        emit_bool_fn(key, fok, gle, ex);
                    }

                    /* Short buffer on field 3 ("Hello World") */
                    req = 0; SetLastError(GLE_SENTINEL);
                    BOOL fok = pStrFld(&ctx, 3, wb, 4, &req); gle = GetLastError();
                    snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
                    emit_bool_fn("inf.strfld.short4", fok, gle, ex);

                    /* Int fields */
                    int iv = -999;
                    SetLastError(GLE_SENTINEL);
                    fok = pIntFld(&ctx, 2, &iv); gle = GetLastError();
                    snprintf(ex, sizeof(ex), "v=%d", iv);
                    emit_bool_fn("inf.intfld.42", fok, gle, ex);

                    iv = -999; SetLastError(GLE_SENTINEL);
                    fok = pIntFld(&ctx, 1, &iv); gle = GetLastError();
                    emit_bool_fn("inf.intfld.nonint", fok, gle, "-");

                    /* Line text */
                    wb[0] = 0; req = 0; SetLastError(GLE_SENTINEL);
                    fok = pLineTxt(&ctx, NULL, NULL, NULL, wb, 128, &req); gle = GetLastError();
                    esc_wstr(wb, fok ? wcslen(wb) : 0, sb, sizeof(sb));
                    snprintf(ex, sizeof(ex), "req=%lu,s=%s", (unsigned long)req, fok ? sb : "-");
                    emit_bool_fn("inf.linetxt.ctx", fok, gle, ex);

                    req = 0; SetLastError(GLE_SENTINEL);
                    fok = pLineTxt(&ctx, NULL, NULL, NULL, wb, 4, &req); gle = GetLastError();
                    snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
                    emit_bool_fn("inf.linetxt.short4", fok, gle, ex);

                    /* NextLine -> Key2 */
                    memset(&ctx2, 0, sizeof(ctx2));
                    SetLastError(GLE_SENTINEL);
                    BOOL nok = pNext(&ctx, &ctx2); gle = GetLastError();
                    emit_bool_fn("inf.next.to_k2", nok, gle, "-");
                    if (nok) {
                        iv = 0;
                        BOOL iok = pIntFld(&ctx2, 2, &iv);
                        snprintf(ex, sizeof(ex), "v=%d", iv);
                        emit_bool_fn("inf.intfld.neg7", iok, GLE_SENTINEL, ex);

                        iv = 0;
                        iok = pIntFld(&ctx2, 3, &iv);
                        snprintf(ex, sizeof(ex), "v=%d", iv);
                        emit_bool_fn("inf.intfld.hex2a", iok, GLE_SENTINEL, ex);
                        emit_u32_fn("inf.fldcnt.key2", pFldCnt(&ctx2), GLE_SENTINEL, "-");

                        SW_INFCONTEXT ctx3, ctx4, ctx5;
                        emit_bool_fn("inf.next.to_k3", pNext(&ctx2, &ctx3), GLE_SENTINEL, "-");
                        emit_u32_fn("inf.fldcnt.key3", pFldCnt(&ctx3), GLE_SENTINEL, "-");
                        emit_bool_fn("inf.next.to_k1b", pNext(&ctx3, &ctx4), GLE_SENTINEL, "-");
                        SetLastError(GLE_SENTINEL);
                        BOOL n5 = pNext(&ctx4, &ctx5); gle = GetLastError();
                        emit_bool_fn("inf.next.eof", n5, gle, "-");
                    }

                    /* FindNextMatchLineW for duplicate Key1 */
                    {
                        typedef BOOL (WINAPI *fn_NextMatchW)(SW_INFCONTEXT *, LPCWSTR, SW_INFCONTEXT *);
                        fn_NextMatchW pNextM = (fn_NextMatchW)gpa(L"setupapi.dll", "SetupFindNextMatchLineW");
                        if (pNextM) {
                            SW_INFCONTEXT cm;
                            memset(&cm, 0, sizeof(cm));
                            BOOL mok = pNextM(&ctx, L"Key1", &cm);
                            wb[0] = 0;
                            if (mok) pStrFld(&cm, 1, wb, 128, NULL);
                            esc_wstr(wb, mok ? wcslen(wb) : 0, sb, sizeof(sb));
                            emit_bool_fn("inf.nextmatch.key1", mok, GLE_SENTINEL, mok ? sb : "-");
                        }
                    }
                }

                /* First line with NULL key */
                memset(&ctx, 0, sizeof(ctx));
                emit_bool_fn("inf.first.null_key", pFirst(hinf, L"TestSec", NULL, &ctx), GLE_SENTINEL, "-");

                /* LineText by section+key directly */
                WCHAR wb2[128]; DWORD req2 = 0;
                SetLastError(GLE_SENTINEL);
                BOOL lok = pLineTxt(NULL, hinf, L"TestSec", L"Key3", wb2, 128, &req2); gle = GetLastError();
                esc_wstr(wb2, lok ? wcslen(wb2) : 0, sb, sizeof(sb));
                emit_bool_fn("inf.linetxt.seckey", lok, gle, lok ? sb : "-");

                /* Missing key / section */
                SetLastError(GLE_SENTINEL);
                ok = pFirst(hinf, L"TestSec", L"NoSuchKey", &ctx); gle = GetLastError();
                emit_bool_fn("inf.first.miss_key", ok, gle, "-");

                SetLastError(GLE_SENTINEL);
                ok = pFirst(hinf, L"NoSuchSec", NULL, &ctx); gle = GetLastError();
                emit_bool_fn("inf.first.miss_sec", ok, gle, "-");

                pCloseInf(hinf);
            }
            /* Negative SetupAPI INF probes (run regardless of hinf) */
            {
                SW_INFCONTEXT bad_ctx; memset(&bad_ctx, 0, sizeof(bad_ctx));
                WCHAR wb0[32]; DWORD req0 = 0; int iv0 = 0;
                emit_int_fn("inf.linecnt.invalid_h", pLineCnt(INVALID_HANDLE_VALUE, L"TestSec"), GLE_SENTINEL, "-");
                TRY_BOOL("inf.first.invalid_h", pFirst(INVALID_HANDLE_VALUE, L"TestSec", NULL, &bad_ctx));
                TRY_U32("inf.fldcnt.zero_ctx", pFldCnt(&bad_ctx));
                TRY_BOOL("inf.strfld.zero_ctx", pStrFld(&bad_ctx, 1, wb0, 32, &req0));
                TRY_BOOL("inf.intfld.zero_ctx", pIntFld(&bad_ctx, 1, &iv0));
                TRY_BOOL("inf.next.zero_ctx", pNext(&bad_ctx, &bad_ctx));
                TRY_BOOL("inf.linetxt.invalid_h", pLineTxt(NULL, INVALID_HANDLE_VALUE, L"TestSec", L"Key1", wb0, 32, &req0));
            }
            DeleteFileW(inf_ok);
            DeleteFileW(inf_bad);
        }
    }

    /* 4B. SetupDi* */
    {
        typedef HANDLE (WINAPI *fn_DiCreate)(const GUID *, HWND);
        typedef BOOL   (WINAPI *fn_DiDestroy)(HANDLE);
        typedef BOOL   (WINAPI *fn_GuidsFromNameW)(LPCWSTR, GUID *, DWORD, PDWORD);
        typedef BOOL   (WINAPI *fn_NameFromGuidW)(const GUID *, LPWSTR, DWORD, PDWORD);

        fn_DiCreate      pDiCr  = (fn_DiCreate)gpa(L"setupapi.dll", "SetupDiCreateDeviceInfoList");
        fn_DiDestroy     pDiDes = (fn_DiDestroy)gpa(L"setupapi.dll", "SetupDiDestroyDeviceInfoList");
        fn_GuidsFromNameW pGfn  = (fn_GuidsFromNameW)gpa(L"setupapi.dll", "SetupDiClassGuidsFromNameW");
        fn_NameFromGuidW  pNfg  = (fn_NameFromGuidW)gpa(L"setupapi.dll", "SetupDiClassNameFromGuidW");

        if (pDiCr && pDiDes) {
            HANDLE h1 = pDiCr(NULL, NULL);
            emit_ptr_fn("sdi.create.null", h1 != INVALID_HANDLE_VALUE ? h1 : NULL, GLE_SENTINEL, "-");
            if (h1 != INVALID_HANDLE_VALUE) emit_bool_fn("sdi.destroy.valid", pDiDes(h1), GLE_SENTINEL, "-");

            HANDLE h2 = pDiCr(&SW_GUID_DEVCLASS_DISPLAY, NULL);
            emit_ptr_fn("sdi.create.display", h2 != INVALID_HANDLE_VALUE ? h2 : NULL, GLE_SENTINEL, "-");
            if (h2 != INVALID_HANDLE_VALUE) pDiDes(h2);

            SetLastError(GLE_SENTINEL);
            BOOL ok = pDiDes(INVALID_HANDLE_VALUE);
            DWORD gle = GetLastError();
            emit_bool_fn("sdi.destroy.invalid", ok, gle, "-");
        }
        if (pGfn) {
            GUID gs[4]; DWORD req = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pGfn(L"Display", gs, 4, &req);
            DWORD gle = GetLastError();
            int match = (ok && req >= 1 && memcmp(&gs[0], &SW_GUID_DEVCLASS_DISPLAY, sizeof(GUID)) == 0) ? 1 : 0;
            snprintf(ex, sizeof(ex), "req=%lu,match=%d", (unsigned long)req, match);
            emit_bool_fn("sdi.guids.display", ok, gle, ex);

            req = 0; SetLastError(GLE_SENTINEL);
            ok = pGfn(L"Display", NULL, 0, &req); gle = GetLastError();
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
            emit_bool_fn("sdi.guids.sizeq", ok, gle, ex);

            req = 99; SetLastError(GLE_SENTINEL);
            ok = pGfn(L"System", gs, 4, &req); gle = GetLastError();
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
            emit_bool_fn("sdi.guids.system", ok, gle, ex);

            req = 99; SetLastError(GLE_SENTINEL);
            ok = pGfn(L"DiskDrive", gs, 4, &req); gle = GetLastError();
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
            emit_bool_fn("sdi.guids.diskdrive", ok, gle, ex);

            req = 99; SetLastError(GLE_SENTINEL);
            ok = pGfn(L"__NoSuchClass24__", gs, 4, &req); gle = GetLastError();
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
            emit_bool_fn("sdi.guids.missing", ok, gle, ex);

            TRY_BOOL("sdi.guids.null_name", pGfn(NULL, gs, 4, &req));
            TRY_BOOL("sdi.guids.null_req", pGfn(L"Display", gs, 4, NULL));
        }
        if (pNfg) {
            WCHAR cname[64]; DWORD req = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pNfg(&SW_GUID_DEVCLASS_DISPLAY, cname, 64, &req);
            DWORD gle = GetLastError();
            esc_wstr(cname, ok ? wcslen(cname) : 0, sb, sizeof(sb));
            emit_bool_fn("sdi.name.display", ok, gle, ok ? sb : "-");

            req = 0; SetLastError(GLE_SENTINEL);
            ok = pNfg(&SW_GUID_DEVCLASS_DISPLAY, cname, 2, &req); gle = GetLastError();
            snprintf(ex, sizeof(ex), "req=%lu", (unsigned long)req);
            emit_bool_fn("sdi.name.short2", ok, gle, ex);

            req = 0; SetLastError(GLE_SENTINEL);
            ok = pNfg(&SW_GUID_BOGUS, cname, 64, &req); gle = GetLastError();
            emit_bool_fn("sdi.name.bogus", ok, gle, "-");

            TRY_BOOL("sdi.name.null_guid", pNfg(NULL, cname, 64, &req));
        }
    }

    /* 4C. CfgMgr32 (cfgmgr32.dll) */
    {
        typedef WORD  (WINAPI *fn_CMVer)(void);
        typedef DWORD (WINAPI *fn_CMLocate)(DWORD *, LPWSTR, ULONG);
        typedef DWORD (WINAPI *fn_CMStatus)(PULONG, PULONG, DWORD, ULONG);
        typedef DWORD (WINAPI *fn_CMListSz)(PULONG, LPCWSTR, ULONG);

        fn_CMVer    pVer  = (fn_CMVer)gpa(L"cfgmgr32.dll", "CM_Get_Version");
        fn_CMLocate pLoc  = (fn_CMLocate)gpa(L"cfgmgr32.dll", "CM_Locate_DevNodeW");
        fn_CMStatus pStat = (fn_CMStatus)gpa(L"cfgmgr32.dll", "CM_Get_DevNode_Status");
        fn_CMListSz pLSz  = (fn_CMListSz)gpa(L"cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW");

        if (pVer) emit_u32_fn("cm.version", (DWORD)pVer(), GLE_SENTINEL, "-");
        DWORD root_dev = 0;
        if (pLoc) {
            DWORD cr = pLoc(&root_dev, NULL, 0 /* CM_LOCATE_DEVNODE_NORMAL */);
            snprintf(ex, sizeof(ex), "dev_gt0=%d", root_dev > 0 ? 1 : 0);
            emit_u32_fn("cm.locate.root", cr, GLE_SENTINEL, ex);

            WCHAR bad_id[] = L"ROOT\\__NOSUCH24__\\0000";
            DWORD d2 = 0;
            emit_u32_fn("cm.locate.bogus", pLoc(&d2, bad_id, 0), GLE_SENTINEL, "-");
            emit_u32_fn("cm.locate.bad_flags", pLoc(&d2, NULL, 0xFFFFu), GLE_SENTINEL, "-");
            TRY_U32("cm.locate.null_out", pLoc(NULL, NULL, 0));
        }
        if (pStat) {
            ULONG st = 0, prob = 0xDEADu;
            if (root_dev) {
                DWORD cr = pStat(&st, &prob, root_dev, 0);
                snprintf(ex, sizeof(ex), "st_nz=%d,prob=%lu", st != 0 ? 1 : 0, (unsigned long)prob);
                emit_u32_fn("cm.status.root", cr, GLE_SENTINEL, ex);
                emit_u32_fn("cm.status.bad_flags", pStat(&st, &prob, root_dev, 1), GLE_SENTINEL, "-");
            }
            emit_u32_fn("cm.status.zero_dev", pStat(&st, &prob, 0, 0), GLE_SENTINEL, "-");
            emit_u32_fn("cm.status.bad_dev", pStat(&st, &prob, 0xDEADu, 0), GLE_SENTINEL, "-");
            TRY_U32("cm.status.null_st", pStat(NULL, &prob, root_dev, 0));
        }
        if (pLSz) {
            ULONG len = 0;
            DWORD cr = pLSz(&len, NULL, 0);
            snprintf(ex, sizeof(ex), "len_gt0=%d", len > 0 ? 1 : 0);
            emit_u32_fn("cm.idlist_sz.all", cr, GLE_SENTINEL, ex);
            emit_u32_fn("cm.idlist_sz.bad_flags", pLSz(&len, NULL, 0xFFFFFFFFu), GLE_SENTINEL, "-");
            TRY_U32("cm.idlist_sz.null_out", pLSz(NULL, NULL, 0));
        }
    }

    /* 4D. MSCMS (mscms.dll) */
    {
        typedef BOOL (WINAPI *fn_GetClrDirW)(LPCWSTR, LPWSTR, PDWORD);
        typedef BOOL (WINAPI *fn_GetStdProfW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
        typedef BOOL (WINAPI *fn_IsValid)(HANDLE, PBOOL);
        typedef BOOL (WINAPI *fn_CloseProf)(HANDLE);

        fn_GetClrDirW  pClrDir = (fn_GetClrDirW)gpa(L"mscms.dll", "GetColorDirectoryW");
        fn_GetStdProfW pStdP   = (fn_GetStdProfW)gpa(L"mscms.dll", "GetStandardColorSpaceProfileW");
        fn_IsValid     pIsVal  = (fn_IsValid)gpa(L"mscms.dll", "IsColorProfileValid");
        fn_CloseProf   pClsP   = (fn_CloseProf)gpa(L"mscms.dll", "CloseColorProfile");

        WCHAR cbuf[MAX_PATH];
        DWORD sz, gle;
        BOOL ok;

        if (pClrDir) {
            sz = 0; SetLastError(GLE_SENTINEL);
            ok = pClrDir(NULL, NULL, &sz); gle = GetLastError();
            snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
            emit_bool_fn("cms.clrdir.sizeq", ok, gle, ex);

            sz = 4; SetLastError(GLE_SENTINEL);
            ok = pClrDir(NULL, cbuf, &sz); gle = GetLastError();
            emit_bool_fn("cms.clrdir.short4", ok, gle, "-");

            sz = sizeof(cbuf); SetLastError(GLE_SENTINEL);
            ok = pClrDir(NULL, cbuf, &sz); gle = GetLastError();
            snprintf(ex, sizeof(ex), "has_color=%d", ok ? wci_contains(cbuf, L"color") : 0);
            emit_bool_fn("cms.clrdir.valid", ok, gle, ex);
            TRY_BOOL("cms.clrdir.null_sz", pClrDir(NULL, cbuf, NULL));
        }
        if (pStdP) {
            const DWORD SW_LCS_sRGB = 0x73524742u;
            sz = 0; SetLastError(GLE_SENTINEL);
            ok = pStdP(NULL, SW_LCS_sRGB, NULL, &sz); gle = GetLastError();
            snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
            emit_bool_fn("cms.stdprof.srgb_sizeq", ok, gle, ex);

            sz = sizeof(cbuf); SetLastError(GLE_SENTINEL);
            ok = pStdP(NULL, SW_LCS_sRGB, cbuf, &sz); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d,has_srgb=%d", (ok && cbuf[0]) ? 1 : 0, ok ? wci_contains(cbuf, L"srgb") : 0);
            emit_bool_fn("cms.stdprof.srgb", ok, gle, ex);

            sz = sizeof(cbuf); SetLastError(GLE_SENTINEL);
            ok = pStdP(NULL, 0x57696E20u /* LCS_WINDOWS_COLOR_SPACE */, cbuf, &sz); gle = GetLastError();
            snprintf(ex, sizeof(ex), "len_gt0=%d", (ok && cbuf[0]) ? 1 : 0);
            emit_bool_fn("cms.stdprof.win", ok, gle, ex);

            sz = sizeof(cbuf); SetLastError(GLE_SENTINEL);
            ok = pStdP(NULL, 0x12345678u, cbuf, &sz); gle = GetLastError();
            emit_bool_fn("cms.stdprof.bad_scs", ok, gle, "-");
            TRY_BOOL("cms.stdprof.null_sz", pStdP(NULL, SW_LCS_sRGB, cbuf, NULL));
        }
        if (pIsVal) {
            BOOL v = TRUE;
            TRY_BOOL("cms.isvalid.null", pIsVal(NULL, &v));
            TRY_BOOL("cms.isvalid.null_out", pIsVal(NULL, NULL));
        }
        if (pClsP) {
            TRY_BOOL("cms.close.null", pClsP(NULL));
        }
    }
}

/* =========================================================================
 * Section 5: RPC-String / UUID / NetAPI / MPR / Normaliz / SmartCard /
 *            WLAN / Bluetooth
 * ========================================================================= */
static void probe_sec5_rpc_net_norm_hw(void)
{
    char ex[192], sb[128];

    /* 5A. RPCRT4 (StringBinding, Binding, UUID) */
    {
        typedef LONG   (WINAPI *fn_StrComposeW)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR *);
        typedef LONG   (WINAPI *fn_StrParseW)(LPWSTR, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *);
        typedef LONG   (WINAPI *fn_StrFreeW)(LPWSTR *);
        typedef LONG   (WINAPI *fn_BindFromStrW)(LPWSTR, void **);
        typedef LONG   (WINAPI *fn_BindToStrW)(void *, LPWSTR *);
        typedef LONG   (WINAPI *fn_BindFree)(void **);
        typedef LONG   (WINAPI *fn_UuidCreate)(GUID *);
        typedef LONG   (WINAPI *fn_UuidToStrW)(const GUID *, LPWSTR *);
        typedef LONG   (WINAPI *fn_UuidFromStrW)(LPWSTR, GUID *);
        typedef int    (WINAPI *fn_UuidCmp)(GUID *, GUID *, LONG *);
        typedef int    (WINAPI *fn_UuidIsNil)(GUID *, LONG *);
        typedef int    (WINAPI *fn_UuidEq)(GUID *, GUID *, LONG *);
        typedef USHORT (WINAPI *fn_UuidHash)(GUID *, LONG *);

        fn_StrComposeW  pComp  = (fn_StrComposeW)gpa(L"rpcrt4.dll", "RpcStringBindingComposeW");
        fn_StrParseW    pParse = (fn_StrParseW)gpa(L"rpcrt4.dll", "RpcStringBindingParseW");
        fn_StrFreeW     pFree  = (fn_StrFreeW)gpa(L"rpcrt4.dll", "RpcStringFreeW");
        fn_BindFromStrW pBFrom = (fn_BindFromStrW)gpa(L"rpcrt4.dll", "RpcBindingFromStringBindingW");
        fn_BindToStrW   pBTo   = (fn_BindToStrW)gpa(L"rpcrt4.dll", "RpcBindingToStringBindingW");
        fn_BindFree     pBFree = (fn_BindFree)gpa(L"rpcrt4.dll", "RpcBindingFree");
        fn_UuidCreate   pUCr   = (fn_UuidCreate)gpa(L"rpcrt4.dll", "UuidCreate");
        fn_UuidToStrW   pUToS  = (fn_UuidToStrW)gpa(L"rpcrt4.dll", "UuidToStringW");
        fn_UuidFromStrW pUFrS  = (fn_UuidFromStrW)gpa(L"rpcrt4.dll", "UuidFromStringW");
        fn_UuidCmp      pUCmp  = (fn_UuidCmp)gpa(L"rpcrt4.dll", "UuidCompare");
        fn_UuidIsNil    pUNil  = (fn_UuidIsNil)gpa(L"rpcrt4.dll", "UuidIsNil");
        fn_UuidEq       pUEq   = (fn_UuidEq)gpa(L"rpcrt4.dll", "UuidEqual");
        fn_UuidHash     pUHash = (fn_UuidHash)gpa(L"rpcrt4.dll", "UuidHash");

        if (pComp && pParse && pFree) {
            WCHAR u_s[] = L"12345678-1234-5678-9abc-def012345678";
            WCHAR ps[] = L"ncacn_ip_tcp", na[] = L"127.0.0.1", ep[] = L"135", opt[] = L"Security=Impersonation";
            WCHAR ps_lrpc[] = L"ncalrpc", ep_lrpc[] = L"sw24ep";
            LPWSTR sb_out = NULL;

            LONG rc = pComp(u_s, ps, na, ep, opt, &sb_out);
            esc_wstr(sb_out ? sb_out : L"", sb_out ? wcslen(sb_out) : 0, sb, sizeof(sb));
            emit_u32_fn("rpc.compose.full", (DWORD)rc, GLE_SENTINEL, sb);
            if (rc == 0 && sb_out) {
                LPWSTR pu = NULL, pp = NULL, pn = NULL, pe = NULL, po = NULL;
                LONG prc = pParse(sb_out, &pu, &pp, &pn, &pe, &po);
                char su[48], sp[24], sn[24], se[16], so[40];
                esc_wstr(pu, pu ? wcslen(pu) : 0, su, sizeof(su));
                esc_wstr(pp, pp ? wcslen(pp) : 0, sp, sizeof(sp));
                esc_wstr(pn, pn ? wcslen(pn) : 0, sn, sizeof(sn));
                esc_wstr(pe, pe ? wcslen(pe) : 0, se, sizeof(se));
                esc_wstr(po, po ? wcslen(po) : 0, so, sizeof(so));
                snprintf(ex, sizeof(ex), "%s|%s|%s|%s|%s", su, sp, sn, se, so);
                emit_u32_fn("rpc.parse.full", (DWORD)prc, GLE_SENTINEL, ex);
                if (pu) pFree(&pu);
                if (pp) pFree(&pp);
                if (pn) pFree(&pn);
                if (pe) pFree(&pe);
                if (po) pFree(&po);
                LONG frc = pFree(&sb_out);
                emit_u32_fn("rpc.strfree.valid", (DWORD)frc, GLE_SENTINEL, sb_out ? "NONNULL" : "NULL");
            }

            sb_out = NULL;
            rc = pComp(NULL, ps_lrpc, NULL, ep_lrpc, NULL, &sb_out);
            esc_wstr(sb_out ? sb_out : L"", sb_out ? wcslen(sb_out) : 0, sb, sizeof(sb));
            emit_u32_fn("rpc.compose.lrpc", (DWORD)rc, GLE_SENTINEL, sb);
            if (rc == 0 && sb_out && pBFrom && pBTo && pBFree) {
                void *bh = NULL;
                LONG brc = pBFrom(sb_out, &bh);
                emit_u32_fn("rpc.bind.from_str", (DWORD)brc, GLE_SENTINEL, bh ? "NONNULL" : "NULL");
                if (brc == 0 && bh) {
                    LPWSTR rt = NULL;
                    LONG trc = pBTo(bh, &rt);
                    esc_wstr(rt ? rt : L"", rt ? wcslen(rt) : 0, sb, sizeof(sb));
                    emit_u32_fn("rpc.bind.to_str", (DWORD)trc, GLE_SENTINEL, sb);
                    if (rt) pFree(&rt);
                    LONG bfrc = pBFree(&bh);
                    emit_u32_fn("rpc.bind.free", (DWORD)bfrc, GLE_SENTINEL, bh ? "NONNULL" : "NULL");
                }
                WCHAR bad_b[] = L"not_a_valid_binding:::[[[";
                void *bh2 = NULL;
                emit_u32_fn("rpc.bind.bad_str", (DWORD)pBFrom(bad_b, &bh2), GLE_SENTINEL, "-");
                if (bh2) pBFree(&bh2);
                emit_u32_fn("rpc.bind.free_null", (DWORD)pBFree(&bh2), GLE_SENTINEL, "-");
            }
            if (sb_out) pFree(&sb_out);

            WCHAR bad_s[] = L"no_colon_here";
            LPWSTR pp2 = NULL;
            emit_u32_fn("rpc.parse.bad_str", (DWORD)pParse(bad_s, NULL, &pp2, NULL, NULL, NULL), GLE_SENTINEL, "-");
            if (pp2) pFree(&pp2);
            TRY_U32("rpc.compose.null_out", (DWORD)pComp(NULL, ps_lrpc, NULL, NULL, NULL, NULL));
            /* Compose variations: protseq only, protseq+netaddr, bad uuid */
            {
                LPWSTR s1 = NULL;
                LONG r1 = pComp(NULL, ps, NULL, NULL, NULL, &s1);
                esc_wstr(s1 ? s1 : L"", s1 ? wcslen(s1) : 0, sb, sizeof(sb));
                emit_u32_fn("rpc.compose.protseq_only", (DWORD)r1, GLE_SENTINEL, sb);
                if (s1) pFree(&s1);

                s1 = NULL;
                r1 = pComp(NULL, ps, na, NULL, NULL, &s1);
                esc_wstr(s1 ? s1 : L"", s1 ? wcslen(s1) : 0, sb, sizeof(sb));
                emit_u32_fn("rpc.compose.prot_net", (DWORD)r1, GLE_SENTINEL, sb);
                if (s1) pFree(&s1);

                WCHAR ps_np[] = L"ncacn_np", ep_np[] = L"\\pipe\\sw24";
                s1 = NULL;
                r1 = pComp(NULL, ps_np, NULL, ep_np, NULL, &s1);
                esc_wstr(s1 ? s1 : L"", s1 ? wcslen(s1) : 0, sb, sizeof(sb));
                emit_u32_fn("rpc.compose.np", (DWORD)r1, GLE_SENTINEL, sb);
                if (s1) pFree(&s1);

                LPWSTR s_empty = NULL;
                WCHAR emp[] = L"";
                r1 = pComp(NULL, emp, NULL, NULL, NULL, &s_empty);
                emit_u32_fn("rpc.compose.empty_ps", (DWORD)r1, GLE_SENTINEL, s_empty ? "NONNULL" : "NULL");
                if (s_empty) pFree(&s_empty);
            }
            LPWSTR null_p = NULL;
            emit_u32_fn("rpc.strfree.null_ptr", (DWORD)pFree(&null_p), GLE_SENTINEL, "-");
            TRY_U32("rpc.strfree.null_arg", (DWORD)pFree(NULL));

            /* RpcNetworkIsProtseqValidW */
            {
                typedef LONG (WINAPI *fn_ProtValidW)(LPWSTR);
                fn_ProtValidW pPV = (fn_ProtValidW)gpa(L"rpcrt4.dll", "RpcNetworkIsProtseqValidW");
                if (pPV) {
                    WCHAR p1[] = L"ncalrpc", p2[] = L"ncacn_ip_tcp", p3[] = L"ncacn_np", p4[] = L"bad_protseq_24";
                    emit_u32_fn("rpc.protseq.lrpc", (DWORD)pPV(p1), GLE_SENTINEL, "-");
                    emit_u32_fn("rpc.protseq.tcp", (DWORD)pPV(p2), GLE_SENTINEL, "-");
                    emit_u32_fn("rpc.protseq.np", (DWORD)pPV(p3), GLE_SENTINEL, "-");
                    emit_u32_fn("rpc.protseq.bad", (DWORD)pPV(p4), GLE_SENTINEL, "-");
                    TRY_U32("rpc.protseq.null", (DWORD)pPV(NULL));
                }
            }
        }

        if (pUCr && pUToS && pUFrS && pUCmp && pUNil && pUEq && pUHash && pFree) {
            GUID u_gen; memset(&u_gen, 0, sizeof(u_gen));
            LONG rc = pUCr(&u_gen);
            LONG st_n = 0;
            int is_nil = pUNil(&u_gen, &st_n);
            snprintf(ex, sizeof(ex), "ok=%d,nil=%d", (rc == 0 || rc == 1824) ? 1 : 0, is_nil);
            emit("rpc.uuid.create", "ok", "-", ex);

            GUID u1 = { 0x12345678u, 0x9ABCu, 0x4DEFu, { 0x81, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF } };
            GUID u2 = { 0x12345679u, 0x9ABCu, 0x4DEFu, { 0x81, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF } };
            GUID u_nil; memset(&u_nil, 0, sizeof(u_nil));

            LPWSTR us = NULL;
            rc = pUToS(&u1, &us);
            esc_wstr(us ? us : L"", us ? wcslen(us) : 0, sb, sizeof(sb));
            emit_u32_fn("rpc.uuid.tostr", (DWORD)rc, GLE_SENTINEL, sb);
            if (us) pFree(&us);

            static const struct { const char *id; const WCHAR *s; } ucases[] = {
                { "lower",  L"12345678-9abc-4def-8123-456789abcdef" },
                { "upper",  L"12345678-9ABC-4DEF-8123-456789ABCDEF" },
                { "nil",    L"00000000-0000-0000-0000-000000000000" },
                { "braced", L"{12345678-9abc-4def-8123-456789abcdef}" },
                { "short",  L"12345678-9abc-4def" },
                { "nonhex", L"12345678-9abc-4def-8123-456789abcdeg" },
                { "empty",  L"" },
            };
            for (size_t i = 0; i < CNT(ucases); i++) {
                WCHAR tmp[64]; wcscpy(tmp, ucases[i].s);
                GUID ug; memset(&ug, 0, sizeof(ug));
                rc = pUFrS(tmp, &ug);
                char key[48];
                snprintf(key, sizeof(key), "rpc.uuid.fromstr.%s", ucases[i].id);
                snprintf(ex, sizeof(ex), "eq_u1=%d", memcmp(&ug, &u1, sizeof(GUID)) == 0 ? 1 : 0);
                emit_u32_fn(key, (DWORD)rc, GLE_SENTINEL, rc == 0 ? ex : "-");
            }
            GUID ug_n;
            TRY_U32("rpc.uuid.fromstr.null", (DWORD)pUFrS(NULL, &ug_n));
            TRY_U32("rpc.uuid.fromstr.null_out", (DWORD)pUFrS(NULL, NULL));
            TRY_U32("rpc.uuid.tostr.null_out", (DWORD)pUToS(&u1, NULL));
            {
                LPWSTR us_nil = NULL;
                LONG r_nil = pUToS(&u_nil, &us_nil);
                esc_wstr(us_nil ? us_nil : L"", us_nil ? wcslen(us_nil) : 0, sb, sizeof(sb));
                emit_u32_fn("rpc.uuid.tostr.nil", (DWORD)r_nil, GLE_SENTINEL, sb);
                if (us_nil) pFree(&us_nil);
            }

            LONG st = 0;
            int c0 = pUCmp(&u1, &u1, &st);
            snprintf(ex, sizeof(ex), "st=0x%lx", (unsigned long)st);
            emit_int_fn("rpc.uuid.cmp.eq", c0, GLE_SENTINEL, ex);

            int c1 = pUCmp(&u1, &u2, &st);
            emit_int_fn("rpc.uuid.cmp.lt", c1, GLE_SENTINEL, "-");

            int c2 = pUCmp(&u2, &u1, &st);
            emit_int_fn("rpc.uuid.cmp.gt", c2, GLE_SENTINEL, "-");

            emit_int_fn("rpc.uuid.cmp.null_u1", pUCmp(NULL, &u1, &st), GLE_SENTINEL, "-");
            emit_int_fn("rpc.uuid.cmp.null_both", pUCmp(NULL, NULL, &st), GLE_SENTINEL, "-");

            emit_int_fn("rpc.uuid.isnil.nil", pUNil(&u_nil, &st), GLE_SENTINEL, "-");
            emit_int_fn("rpc.uuid.isnil.nonnil", pUNil(&u1, &st), GLE_SENTINEL, "-");
            emit_int_fn("rpc.uuid.isnil.null", pUNil(NULL, &st), GLE_SENTINEL, "-");

            emit_int_fn("rpc.uuid.eq.same", pUEq(&u1, &u1, &st), GLE_SENTINEL, "-");
            emit_int_fn("rpc.uuid.eq.diff", pUEq(&u1, &u2, &st), GLE_SENTINEL, "-");
            emit_int_fn("rpc.uuid.eq.null_nil", pUEq(NULL, &u_nil, &st), GLE_SENTINEL, "-");

            /* UuidCreateNil */
            {
                typedef LONG (WINAPI *fn_UuidCrNil)(GUID *);
                fn_UuidCrNil pCN = (fn_UuidCrNil)gpa(L"rpcrt4.dll", "UuidCreateNil");
                if (pCN) {
                    GUID gn; memset(&gn, 0xAA, sizeof(gn));
                    LONG rcn = pCN(&gn);
                    LONG st2 = 0;
                    snprintf(ex, sizeof(ex), "nil=%d", pUNil(&gn, &st2));
                    emit_u32_fn("rpc.uuid.create_nil", (DWORD)rcn, GLE_SENTINEL, ex);
                }
            }

            /* Check DceErrorInqTextW on RPC_S_OK & invalid */
            {
                typedef LONG (WINAPI *fn_DceErrW)(LONG, LPWSTR);
                fn_DceErrW pDce = (fn_DceErrW)gpa(L"rpcrt4.dll", "DceErrorInqTextW");
                if (pDce) {
                    WCHAR ebuf[256] = { 0 };
                    LONG r_ok = pDce(0, ebuf);
                    snprintf(ex, sizeof(ex), "len_gt0=%d", (r_ok == 0 && ebuf[0]) ? 1 : 0);
                    emit_u32_fn("rpc.dce_err.ok", (DWORD)r_ok, GLE_SENTINEL, ex);
                    ebuf[0] = 0;
                    LONG r_inv = pDce(1706 /* RPC_S_INVALID_ENDPOINT_FORMAT */, ebuf);
                    snprintf(ex, sizeof(ex), "len_gt0=%d", (r_inv == 0 && ebuf[0]) ? 1 : 0);
                    emit_u32_fn("rpc.dce_err.inv_ep", (DWORD)r_inv, GLE_SENTINEL, ex);
                }
            }
            USHORT h1 = pUHash(&u1, &st);
            snprintf(ex, sizeof(ex), "st=0x%lx", (unsigned long)st);
            emit_u32_fn("rpc.uuid.hash.u1", h1, GLE_SENTINEL, ex);
            emit_u32_fn("rpc.uuid.hash.nil", pUHash(&u_nil, &st), GLE_SENTINEL, "-");
            emit_u32_fn("rpc.uuid.hash.null", pUHash(NULL, &st), GLE_SENTINEL, "-");
        }
    }

    /* 5B. NetApiBuffer* (netapi32.dll) */
    {
        typedef DWORD (WINAPI *fn_NetAlloc)(DWORD, LPVOID *);
        typedef DWORD (WINAPI *fn_NetSize)(LPVOID, LPDWORD);
        typedef DWORD (WINAPI *fn_NetRealloc)(LPVOID, DWORD, LPVOID *);
        typedef DWORD (WINAPI *fn_NetFree)(LPVOID);

        fn_NetAlloc   pAlloc   = (fn_NetAlloc)gpa(L"netapi32.dll", "NetApiBufferAllocate");
        fn_NetSize    pSize    = (fn_NetSize)gpa(L"netapi32.dll", "NetApiBufferSize");
        fn_NetRealloc pRealloc = (fn_NetRealloc)gpa(L"netapi32.dll", "NetApiBufferReallocate");
        fn_NetFree    pFree    = (fn_NetFree)gpa(L"netapi32.dll", "NetApiBufferFree");

        if (pAlloc && pSize && pRealloc && pFree) {
            LPVOID p = NULL;
            DWORD rc = pAlloc(64, &p);
            emit_u32_fn("net.buf.alloc64", rc, GLE_SENTINEL, p ? "NONNULL" : "NULL");
            if (rc == 0 && p) {
                memset(p, 0x5A, 64);
                DWORD sz = 0;
                rc = pSize(p, &sz);
                snprintf(ex, sizeof(ex), "ge64=%d", sz >= 64 ? 1 : 0);
                emit_u32_fn("net.buf.size64", rc, GLE_SENTINEL, ex);

                LPVOID p2 = NULL;
                rc = pRealloc(p, 256, &p2);
                int preserved = (rc == 0 && p2 && ((BYTE *)p2)[0] == 0x5A && ((BYTE *)p2)[63] == 0x5A) ? 1 : 0;
                snprintf(ex, sizeof(ex), "pres=%d", preserved);
                emit_u32_fn("net.buf.realloc256", rc, GLE_SENTINEL, ex);
                if (rc == 0 && p2) {
                    p = p2;
                    sz = 0;
                    rc = pSize(p, &sz);
                    snprintf(ex, sizeof(ex), "ge256=%d", sz >= 256 ? 1 : 0);
                    emit_u32_fn("net.buf.size256", rc, GLE_SENTINEL, ex);
                }
                emit_u32_fn("net.buf.free", pFree(p), GLE_SENTINEL, "-");
            }
            LPVOID p0 = NULL;
            rc = pAlloc(0, &p0);
            emit_u32_fn("net.buf.alloc0", rc, GLE_SENTINEL, p0 ? "NONNULL" : "NULL");
            if (p0) pFree(p0);

            LPVOID p4k = NULL;
            rc = pAlloc(4096, &p4k);
            if (rc == 0 && p4k) {
                DWORD sz4k = 0;
                pSize(p4k, &sz4k);
                snprintf(ex, sizeof(ex), "ge4096=%d", sz4k >= 4096 ? 1 : 0);
                emit_u32_fn("net.buf.alloc4k", rc, GLE_SENTINEL, ex);
                LPVOID psh = NULL;
                rc = pRealloc(p4k, 16, &psh);
                DWORD sz16 = 0;
                if (rc == 0 && psh) pSize(psh, &sz16);
                snprintf(ex, sizeof(ex), "ge16=%d", sz16 >= 16 ? 1 : 0);
                emit_u32_fn("net.buf.shrink16", rc, GLE_SENTINEL, ex);
                if (rc == 0 && psh) pFree(psh); else pFree(p4k);
            }

            LPVOID prn = NULL;
            rc = pRealloc(NULL, 32, &prn);
            emit_u32_fn("net.buf.realloc_null", rc, GLE_SENTINEL, prn ? "NONNULL" : "NULL");
            if (prn) pFree(prn);

            DWORD sz0 = 99;
            emit_u32_fn("net.buf.size_null", pSize(NULL, &sz0), GLE_SENTINEL, "-");
            emit_u32_fn("net.buf.free_null", pFree(NULL), GLE_SENTINEL, "-");
            TRY_U32("net.buf.alloc_nullout", pAlloc(16, NULL));
            TRY_U32("net.buf.size_nullout", pSize(NULL, NULL));
        }
    }

    /* 5C. MPR (mpr.dll) */
    {
        typedef DWORD (WINAPI *fn_WNetConnW)(LPCWSTR, LPWSTR, LPDWORD);
        typedef DWORD (WINAPI *fn_WNetUnivW)(LPCWSTR, DWORD, LPVOID, LPDWORD);

        fn_WNetConnW pConn = (fn_WNetConnW)gpa(L"mpr.dll", "WNetGetConnectionW");
        fn_WNetUnivW pUniv = (fn_WNetUnivW)gpa(L"mpr.dll", "WNetGetUniversalNameW");

        if (pConn) {
            WCHAR rbuf[128]; DWORD cch = 128;
            emit_u32_fn("mpr.conn.local_c", pConn(L"C:", rbuf, &cch), GLE_SENTINEL, "-");
            cch = 128;
            emit_u32_fn("mpr.conn.bad_drv", pConn(L"NOTADRV", rbuf, &cch), GLE_SENTINEL, "-");
            cch = 128;
            emit_u32_fn("mpr.conn.empty", pConn(L"", rbuf, &cch), GLE_SENTINEL, "-");
            TRY_U32("mpr.conn.null_local", pConn(NULL, rbuf, &cch));
            TRY_U32("mpr.conn.null_cch", pConn(L"C:", rbuf, NULL));
        }
        if (pUniv) {
            BYTE ubuf[512]; DWORD sz = sizeof(ubuf);
            emit_u32_fn("mpr.univ.local_c", pUniv(L"C:\\Windows", 1 /* UNIVERSAL_NAME_INFO_LEVEL */, ubuf, &sz), GLE_SENTINEL, "-");
            sz = sizeof(ubuf);
            emit_u32_fn("mpr.univ.remote_lvl", pUniv(L"C:\\Windows", 2 /* REMOTE_NAME_INFO_LEVEL */, ubuf, &sz), GLE_SENTINEL, "-");
            sz = sizeof(ubuf);
            emit_u32_fn("mpr.univ.bad_lvl", pUniv(L"C:\\Windows", 99, ubuf, &sz), GLE_SENTINEL, "-");
            sz = sizeof(ubuf);
            emit_u32_fn("mpr.univ.rel", pUniv(L"rel\\path", 1, ubuf, &sz), GLE_SENTINEL, "-");
            TRY_U32("mpr.univ.null_path", pUniv(NULL, 1, ubuf, &sz));
            TRY_U32("mpr.univ.null_sz", pUniv(L"C:\\Windows", 1, ubuf, NULL));
        }
    }

    /* 5D. Normaliz (normaliz.dll) */
    {
        typedef int  (WINAPI *fn_NormStr)(int, LPCWSTR, int, LPWSTR, int);
        typedef BOOL (WINAPI *fn_IsNorm)(int, LPCWSTR, int);
        typedef int  (WINAPI *fn_Idn)(DWORD, LPCWSTR, int, LPWSTR, int);

        fn_NormStr pNorm   = (fn_NormStr)gpa2(L"normaliz.dll", L"kernel32.dll", "NormalizeString");
        fn_IsNorm  pIsNorm = (fn_IsNorm)gpa2(L"normaliz.dll", L"kernel32.dll", "IsNormalizedString");
        fn_Idn     pIdnA   = (fn_Idn)gpa2(L"normaliz.dll", L"kernel32.dll", "IdnToAscii");
        fn_Idn     pIdnU   = (fn_Idn)gpa2(L"normaliz.dll", L"kernel32.dll", "IdnToUnicode");
        fn_Idn     pIdnN   = (fn_Idn)gpa2(L"normaliz.dll", L"kernel32.dll", "IdnToNameprepUnicode");

        if (pNorm && pIsNorm) {
            const WCHAR s_de[] = { L'e', 0x0301, 0 };  /* e + combining acute */
            const WCHAR s_cp[] = { 0x00E9, 0 };        /* precomposed e-acute */
            const WCHAR s_fi[] = { 0xFB01, 0 };        /* fi ligature */
            WCHAR out[64];
            DWORD gle;
            int r;

            /* NFC: e + U+0301 -> U+00E9 */
            SetLastError(GLE_SENTINEL);
            r = pNorm(1 /* NormalizationC */, s_de, 2, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfc.e_acute", r, gle, sb);

            /* NFD: U+00E9 -> e + U+0301 */
            SetLastError(GLE_SENTINEL);
            r = pNorm(2 /* NormalizationD */, s_cp, 1, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfd.e_acute", r, gle, sb);

            /* NFKC: U+FB01 -> "fi" */
            SetLastError(GLE_SENTINEL);
            r = pNorm(5 /* NormalizationKC */, s_fi, 1, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfkc.fi", r, gle, sb);

            /* NFKD: U+FB01 + U+00E9 -> "fie" + U+0301 */
            const WCHAR s_fide[] = { 0xFB01, 0x00E9, 0 };
            SetLastError(GLE_SENTINEL);
            r = pNorm(6 /* NormalizationKD */, s_fide, 2, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfkd.fi_e", r, gle, sb);

            /* Hangul syllable U+AC00 NFD -> 2 Jamo, NFC -> back */
            const WCHAR s_han[] = { 0xAC00, 0 };
            SetLastError(GLE_SENTINEL);
            r = pNorm(2, s_han, 1, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfd.hangul", r, gle, sb);
            if (r > 0) {
                WCHAR out2[16];
                int r2 = pNorm(1, out, r, out2, 16);
                esc_wstr(out2, r2 > 0 ? (size_t)r2 : 0, sb, sizeof(sb));
                emit_int_fn("norm.nfc.hangul_rt", r2, GLE_SENTINEL, sb);
            }

            /* Superscript 2 (U+00B2) -> NFKC "2" */
            const WCHAR s_sup2[] = { 0x00B2, 0 };
            SetLastError(GLE_SENTINEL);
            r = pNorm(5, s_sup2, 1, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfkc.sup2", r, gle, sb);

            /* ASCII passthrough */
            SetLastError(GLE_SENTINEL);
            r = pNorm(1, L"Hello24", 7, out, 64); gle = GetLastError();
            esc_wstr(out, r > 0 ? (size_t)r : 0, sb, sizeof(sb));
            emit_int_fn("norm.nfc.ascii", r, gle, sb);

            /* Estimate size (cwDstLength=0), short buffer, bad form, empty, NULL */
            SetLastError(GLE_SENTINEL);
            r = pNorm(2, s_cp, 1, NULL, 0); gle = GetLastError();
            emit_int_fn("norm.nfd.est", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pNorm(2, s_cp, 1, out, 1); gle = GetLastError();
            emit_int_fn("norm.nfd.short1", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pNorm(99, L"abc", 3, out, 64); gle = GetLastError();
            emit_int_fn("norm.bad_form", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pNorm(1, L"", 0, out, 64); gle = GetLastError();
            emit_int_fn("norm.empty", r, gle, "-");

            TRY_INT("norm.null_src", pNorm(1, NULL, -1, out, 64));

            /* IsNormalizedString */
            emit_bool_fn("norm.is.nfc_true", pIsNorm(1, s_cp, 1), GLE_SENTINEL, "-");
            emit_bool_fn("norm.is.nfc_false", pIsNorm(1, s_de, 2), GLE_SENTINEL, "-");
            emit_bool_fn("norm.is.nfd_true", pIsNorm(2, s_de, 2), GLE_SENTINEL, "-");
            emit_bool_fn("norm.is.nfd_false", pIsNorm(2, s_cp, 1), GLE_SENTINEL, "-");
            emit_bool_fn("norm.is.nfkc_false", pIsNorm(5, s_fi, 1), GLE_SENTINEL, "-");
            SetLastError(GLE_SENTINEL);
            BOOL bbad = pIsNorm(99, L"a", 1); gle = GetLastError();
            emit_bool_fn("norm.is.bad_form", bbad, gle, "-");
        }

        if (pIdnA && pIdnU && pIdnN) {
            const WCHAR u_munchen[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
            WCHAR out[128];
            DWORD gle;
            int r;

            SetLastError(GLE_SENTINEL);
            r = pIdnA(0, u_munchen, -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.toascii.munchen", r, gle, sb);

            SetLastError(GLE_SENTINEL);
            r = pIdnA(0, L"example.com", -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.toascii.plain", r, gle, sb);

            SetLastError(GLE_SENTINEL);
            r = pIdnA(0, u_munchen, -1, out, 4); gle = GetLastError();
            emit_int_fn("idn.toascii.short4", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pIdnA(0, L"", 0, out, 128); gle = GetLastError();
            emit_int_fn("idn.toascii.empty", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pIdnA(2 /* IDN_USE_STD3_ASCII_RULES */, L"bad_host!.com", -1, out, 128); gle = GetLastError();
            emit_int_fn("idn.toascii.std3_bad", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pIdnU(0, L"xn--mnchen-3ya.de", -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.tounicode.munchen", r, gle, sb);

            SetLastError(GLE_SENTINEL);
            r = pIdnU(0, L"example.com", -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.tounicode.plain", r, gle, sb);

            SetLastError(GLE_SENTINEL);
            r = pIdnU(0, L"", 0, out, 128); gle = GetLastError();
            emit_int_fn("idn.tounicode.empty", r, gle, "-");

            const WCHAR u_upper[] = { L'M', 0x00DC, L'N', L'C', L'H', L'E', L'N', L'.', L'D', L'E', 0 };
            SetLastError(GLE_SENTINEL);
            r = pIdnN(0, u_upper, -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.nameprep.upper", r, gle, sb);

            const WCHAR u_greek[] = { 0x03B1, 0x03B2, 0x03B3, L'.', L'g', L'r', 0 };
            SetLastError(GLE_SENTINEL);
            r = pIdnA(0, u_greek, -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.toascii.greek", r, gle, sb);
            if (r > 0) {
                WCHAR rt[64];
                int r2 = pIdnU(0, out, -1, rt, 64);
                esc_wstr(rt, r2 > 0 ? wcslen(rt) : 0, sb, sizeof(sb));
                emit_int_fn("idn.tounicode.greek_rt", r2, GLE_SENTINEL, sb);
            }

            const WCHAR u_fw[] = { 0xFF21, 0xFF22, L'.', L'c', L'o', L'm', 0 };
            SetLastError(GLE_SENTINEL);
            r = pIdnN(0, u_fw, -1, out, 128); gle = GetLastError();
            esc_wstr(out, r > 0 ? wcslen(out) : 0, sb, sizeof(sb));
            emit_int_fn("idn.nameprep.fullwidth", r, gle, sb);

            SetLastError(GLE_SENTINEL);
            r = pIdnN(0, L"", 0, out, 128); gle = GetLastError();
            emit_int_fn("idn.nameprep.empty", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pIdnU(0, L"xn--mnchen-3ya.de", -1, out, 3); gle = GetLastError();
            emit_int_fn("idn.tounicode.short3", r, gle, "-");

            SetLastError(GLE_SENTINEL);
            r = pIdnU(0, L"xn--invalid---punycode", -1, out, 128); gle = GetLastError();
            emit_int_fn("idn.tounicode.bad_puny", r, gle, "-");

            TRY_INT("idn.toascii.null", pIdnA(0, NULL, -1, out, 128));
            TRY_INT("idn.tounicode.null", pIdnU(0, NULL, -1, out, 128));
            TRY_INT("idn.nameprep.null", pIdnN(0, NULL, -1, out, 128));
        }
    }

    /* 5E. SmartCard / WLAN / Bluetooth (headless-safe probes) */
    {
        typedef LONG   (WINAPI *fn_ScEst)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
        typedef LONG   (WINAPI *fn_ScRel)(ULONG_PTR);
        typedef DWORD  (WINAPI *fn_WlOpen)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD  (WINAPI *fn_WlClose)(HANDLE, PVOID);
        typedef HANDLE (WINAPI *fn_BtFind)(const SW_BLUETOOTH_FIND_RADIO_PARAMS *, HANDLE *);
        typedef BOOL   (WINAPI *fn_BtClose)(HANDLE);

        fn_ScEst   pScEst   = (fn_ScEst)gpa(L"winscard.dll", "SCardEstablishContext");
        fn_ScRel   pScRel   = (fn_ScRel)gpa(L"winscard.dll", "SCardReleaseContext");
        fn_WlOpen  pWlOpen  = (fn_WlOpen)gpa(L"wlanapi.dll", "WlanOpenHandle");
        fn_WlClose pWlClose = (fn_WlClose)gpa(L"wlanapi.dll", "WlanCloseHandle");
        fn_BtFind  pBtFind  = (fn_BtFind)gpa2(L"bluetoothapis.dll", L"bthprops.cpl", "BluetoothFindFirstRadio");
        fn_BtClose pBtClose = (fn_BtClose)gpa2(L"bluetoothapis.dll", L"bthprops.cpl", "BluetoothFindRadioClose");

        if (pScEst && pScRel) {
            ULONG_PTR ctx = 0;
            emit_u32_fn("scard.est.bad_scope", (DWORD)pScEst(0x99u, NULL, NULL, &ctx), GLE_SENTINEL, "-");
            TRY_U32("scard.est.null_out", (DWORD)pScEst(0, NULL, NULL, NULL));
            LONG sc_rc = pScEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx);
            emit_u32_fn("scard.est.user", (DWORD)sc_rc, GLE_SENTINEL, "-");
            if (sc_rc == 0 && ctx) emit_u32_fn("scard.rel.valid", (DWORD)pScRel(ctx), GLE_SENTINEL, "-");
            emit_u32_fn("scard.rel.zero", (DWORD)pScRel(0), GLE_SENTINEL, "-");
        }
        if (pWlOpen && pWlClose) {
            DWORD neg = 0; HANDLE hw = NULL;
            TRY_U32("wlan.open.null_neg", pWlOpen(2, NULL, NULL, &hw));
            TRY_U32("wlan.open.null_h", pWlOpen(2, NULL, &neg, NULL));
            emit_u32_fn("wlan.open.ver0", pWlOpen(0, NULL, &neg, &hw), GLE_SENTINEL, "-");
            if (hw) { pWlClose(hw, NULL); hw = NULL; }
            DWORD wrc = pWlOpen(2, NULL, &neg, &hw);
            emit_u32_fn("wlan.open.ver2", wrc, GLE_SENTINEL, "-");
            if (wrc == 0 && hw) pWlClose(hw, NULL);
            TRY_U32("wlan.close.null", pWlClose(NULL, NULL));
        }
        if (pBtFind && pBtClose) {
            HANDLE hrad = NULL;
            SW_BLUETOOTH_FIND_RADIO_PARAMS p0 = { 0 }, pbad = { 99 }, pok = { sizeof(SW_BLUETOOTH_FIND_RADIO_PARAMS) };
            SetLastError(GLE_SENTINEL);
            HANDLE hf = pBtFind(&p0, &hrad); DWORD gle = GetLastError();
            emit_ptr_fn("bt.find.sz0", hf, gle, "-");
            if (hf) pBtClose(hf);

            SetLastError(GLE_SENTINEL);
            hf = pBtFind(&pbad, &hrad); gle = GetLastError();
            emit_ptr_fn("bt.find.bad_sz", hf, gle, "-");
            if (hf) pBtClose(hf);

            TRY_PTR("bt.find.null_p", pBtFind(NULL, &hrad));
            TRY_PTR("bt.find.null_out", pBtFind(&pok, NULL));

            SetLastError(GLE_SENTINEL);
            hf = pBtFind(&pok, &hrad); gle = GetLastError();
            emit_ptr_fn("bt.find.valid", hf, gle, "-");
            if (hrad) CloseHandle(hrad);
            if (hf) pBtClose(hf);
        }
    }
}

/* =========================================================================
 * Section 6: D3DCompiler (d3dcompiler_47.dll) & GLU (glu32.dll)
 * ========================================================================= */
static const void *d3d_blob_ptr(void *blob)
{
    typedef const void * (STDMETHODCALLTYPE *fn_Ptr)(void *);
    return blob ? COM_FN(fn_Ptr, blob, 3)(blob) : NULL;
}

static SIZE_T d3d_blob_sz(void *blob)
{
    typedef SIZE_T (STDMETHODCALLTYPE *fn_Sz)(void *);
    return blob ? COM_FN(fn_Sz, blob, 4)(blob) : 0;
}

static void probe_sec6_d3dcompiler_glu(void)
{
    char ex[192], sb[128];

    /* 6A. D3DCompiler */
    {
        typedef HRESULT (WINAPI *fn_CreateBlob)(SIZE_T, void **);
        typedef HRESULT (WINAPI *fn_Compile)(const void *, SIZE_T, const char *, const SW_D3D_SHADER_MACRO *,
                                             void *, const char *, const char *, UINT, UINT, void **, void **);
        typedef HRESULT (WINAPI *fn_Disasm)(const void *, SIZE_T, UINT, const char *, void **);
        typedef HRESULT (WINAPI *fn_Reflect)(const void *, SIZE_T, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_Strip)(const void *, SIZE_T, UINT, void **);
        typedef HRESULT (WINAPI *fn_GetPart)(const void *, SIZE_T, UINT, UINT, void **);

        fn_CreateBlob pBlob    = (fn_CreateBlob)gpa(L"d3dcompiler_47.dll", "D3DCreateBlob");
        fn_Compile    pComp    = (fn_Compile)gpa(L"d3dcompiler_47.dll", "D3DCompile");
        fn_Disasm     pDis     = (fn_Disasm)gpa(L"d3dcompiler_47.dll", "D3DDisassemble");
        fn_Reflect    pRefl    = (fn_Reflect)gpa(L"d3dcompiler_47.dll", "D3DReflect");
        fn_Strip      pStrip   = (fn_Strip)gpa(L"d3dcompiler_47.dll", "D3DStripShader");
        fn_GetPart    pGetPart = (fn_GetPart)gpa(L"d3dcompiler_47.dll", "D3DGetBlobPart");

        if (pBlob) {
            void *b = NULL;
            HRESULT hr = pBlob(64, &b);
            snprintf(ex, sizeof(ex), "b=%s,sz=%zu,ptr=%s", b ? "NONNULL" : "NULL",
                     (size_t)d3d_blob_sz(b), d3d_blob_ptr(b) ? "NONNULL" : "NULL");
            emit_hr("d3dc.blob.64", hr, ex);
            if (b) com_release(b);

            b = NULL;
            hr = pBlob(0, &b);
            snprintf(ex, sizeof(ex), "b=%s,sz=%zu", b ? "NONNULL" : "NULL", (size_t)d3d_blob_sz(b));
            emit_hr("d3dc.blob.0", hr, ex);
            if (b) com_release(b);

            TRY_HR("d3dc.blob.null_out", pBlob(32, NULL));
        }

        if (pComp) {
            static const char hlsl_vs[] =
                "struct VSIn { float4 pos : POSITION; float2 uv : TEXCOORD0; };\n"
                "struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };\n"
                "VSOut main(VSIn i) { VSOut o; o.pos = i.pos; o.uv = i.uv; return o; }\n";
            static const char hlsl_ps[] =
                "float4 main(float4 c : COLOR0) : SV_TARGET { return c * SCALE_VAL; }\n";
            static const char hlsl_err[] =
                "float4 main(float4 p : POSITION) : SV_POSITION { return undef_var; }\n";

            void *vs_code = NULL, *vs_err = NULL;
            HRESULT hr = pComp(hlsl_vs, sizeof(hlsl_vs) - 1, "sw24_vs.hlsl", NULL, NULL,
                               "main", "vs_4_0", 0, 0, &vs_code, &vs_err);
            snprintf(ex, sizeof(ex), "code=%s,sz_gt0=%d,err=%s",
                     vs_code ? "NONNULL" : "NULL", d3d_blob_sz(vs_code) > 0 ? 1 : 0,
                     vs_err ? "NONNULL" : "NULL");
            emit_hr("d3dc.compile.vs40", hr, ex);
            if (vs_err) { com_release(vs_err); vs_err = NULL; }

            /* Compile PS with #define */
            SW_D3D_SHADER_MACRO defs[2] = { { "SCALE_VAL", "2.0" }, { NULL, NULL } };
            void *ps_code = NULL, *ps_err = NULL;
            hr = pComp(hlsl_ps, sizeof(hlsl_ps) - 1, "sw24_ps.hlsl", defs, NULL,
                       "main", "ps_4_0", 0, 0, &ps_code, &ps_err);
            snprintf(ex, sizeof(ex), "code=%s,sz_gt0=%d", ps_code ? "NONNULL" : "NULL", d3d_blob_sz(ps_code) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.ps40_def", hr, ex);
            if (ps_err) { com_release(ps_err); ps_err = NULL; }

            /* Compile PS missing #define -> fails with error blob */
            void *ps_fail = NULL;
            hr = pComp(hlsl_ps, sizeof(hlsl_ps) - 1, "sw24_ps.hlsl", NULL, NULL,
                       "main", "ps_4_0", 0, 0, &ps_fail, &ps_err);
            snprintf(ex, sizeof(ex), "code=%s,err_gt0=%d", ps_fail ? "NONNULL" : "NULL", d3d_blob_sz(ps_err) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.ps40_nodef", hr, ex);
            if (ps_fail) com_release(ps_fail);
            if (ps_err) { com_release(ps_err); ps_err = NULL; }

            /* Syntax/semantic error */
            void *ec = NULL, *ee = NULL;
            hr = pComp(hlsl_err, sizeof(hlsl_err) - 1, "err.hlsl", NULL, NULL,
                       "main", "vs_4_0", 0, 0, &ec, &ee);
            snprintf(ex, sizeof(ex), "code=%s,err_gt0=%d", ec ? "NONNULL" : "NULL", d3d_blob_sz(ee) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.syntax_err", hr, ex);
            if (ec) com_release(ec);
            if (ee) com_release(ee);

            /* Bad target / missing entry / NULL args */
            ec = NULL; ee = NULL;
            hr = pComp(hlsl_vs, sizeof(hlsl_vs) - 1, NULL, NULL, NULL, "main", "vs_9_9", 0, 0, &ec, &ee);
            emit_hr("d3dc.compile.bad_target", hr, ec ? "NONNULL" : "NULL");
            if (ec) com_release(ec);
            if (ee) com_release(ee);

            ec = NULL; ee = NULL;
            hr = pComp(hlsl_vs, sizeof(hlsl_vs) - 1, NULL, NULL, NULL, "no_entry", "vs_4_0", 0, 0, &ec, &ee);
            emit_hr("d3dc.compile.bad_entry", hr, ec ? "NONNULL" : "NULL");
            if (ec) com_release(ec);
            if (ee) com_release(ee);

            ec = NULL; ee = NULL;
            hr = pComp(hlsl_vs, sizeof(hlsl_vs) - 1, NULL, NULL, NULL, "main", "vs_4_0", 1u << 15 /* OPT_LEVEL3 */, 0, &ec, &ee);
            snprintf(ex, sizeof(ex), "sz_gt0=%d", d3d_blob_sz(ec) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.vs40_o3", hr, ex);
            if (ec) com_release(ec);
            if (ee) com_release(ee);

            ec = NULL; ee = NULL;
            hr = pComp(hlsl_ps, sizeof(hlsl_ps) - 1, NULL, defs, NULL, "main", "ps_5_0", 0, 0, &ec, &ee);
            snprintf(ex, sizeof(ex), "sz_gt0=%d", d3d_blob_sz(ec) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.ps50", hr, ex);
            if (ec) com_release(ec);
            if (ee) com_release(ee);

            TRY_HR("d3dc.compile.null_src", pComp(NULL, 10, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &ec, NULL));
            TRY_HR("d3dc.compile.zero_sz", pComp(hlsl_vs, 0, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &ec, NULL));
            TRY_HR("d3dc.compile.null_out", pComp(hlsl_vs, sizeof(hlsl_vs) - 1, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, NULL, NULL));

            /* Disassemble, Reflect, Strip, GetBlobPart on valid VS & PS bytecode */
            if (vs_code && d3d_blob_ptr(vs_code) && d3d_blob_sz(vs_code) > 0) {
                const void *bc = d3d_blob_ptr(vs_code);
                SIZE_T bsz = d3d_blob_sz(vs_code);

                if (pDis) {
                    void *dis = NULL;
                    hr = pDis(bc, bsz, 0, NULL, &dis);
                    const char *txt = (const char *)d3d_blob_ptr(dis);
                    snprintf(ex, sizeof(ex), "sz_gt0=%d,has_vs40=%d,has_mov=%d",
                             d3d_blob_sz(dis) > 0 ? 1 : 0,
                             (txt && strstr(txt, "vs_4_0")) ? 1 : 0,
                             (txt && strstr(txt, "mov")) ? 1 : 0);
                    emit_hr("d3dc.disasm.vs40", hr, ex);
                    if (dis) { com_release(dis); dis = NULL; }

                    hr = pDis(bc, bsz, 4 /* INSTRUCTION_NUMBERING */, "sw24_comment", &dis);
                    txt = (const char *)d3d_blob_ptr(dis);
                    snprintf(ex, sizeof(ex), "has_cmt=%d", (txt && strstr(txt, "sw24_comment")) ? 1 : 0);
                    emit_hr("d3dc.disasm.comment", hr, ex);
                    if (dis) com_release(dis);

                    BYTE junk[32] = { 1, 2, 3, 4 };
                    dis = NULL;
                    hr = pDis(junk, sizeof(junk), 0, NULL, &dis);
                    emit_hr("d3dc.disasm.junk", hr, dis ? "NONNULL" : "NULL");
                    if (dis) com_release(dis);
                    TRY_HR("d3dc.disasm.null_src", pDis(NULL, 16, 0, NULL, &dis));
                    TRY_HR("d3dc.disasm.null_out", pDis(bc, bsz, 0, NULL, NULL));
                }

                if (pRefl) {
                    typedef HRESULT (STDMETHODCALLTYPE *fn_GetDesc)(void *, SW_D3D11_SHADER_DESC *);
                    void *refl = NULL;
                    hr = pRefl(bc, bsz, &SW_IID_ID3D11ShaderReflection, &refl);
                    emit_hr("d3dc.reflect.vs40", hr, refl ? "NONNULL" : "NULL");
                    if (SUCCEEDED(hr) && refl) {
                        SW_D3D11_SHADER_DESC sd;
                        memset(&sd, 0, sizeof(sd));
                        hr = COM_FN(fn_GetDesc, refl, 3)(refl, &sd);
                        snprintf(ex, sizeof(ex), "in=%u,out=%u,cb=%u,ins_gt0=%d",
                                 sd.InputParameters, sd.OutputParameters, sd.ConstantBuffers,
                                 sd.InstructionCount > 0 ? 1 : 0);
                        emit_hr("d3dc.reflect.vs_desc", hr, ex);
                        TRY_HR("d3dc.reflect.desc_null", COM_FN(fn_GetDesc, refl, 3)(refl, NULL));
                        com_release(refl);
                    }

                    if (ps_code) {
                        refl = NULL;
                        hr = pRefl(d3d_blob_ptr(ps_code), d3d_blob_sz(ps_code), &SW_IID_ID3D11ShaderReflection, &refl);
                        if (SUCCEEDED(hr) && refl) {
                            SW_D3D11_SHADER_DESC sd;
                            memset(&sd, 0, sizeof(sd));
                            hr = COM_FN(fn_GetDesc, refl, 3)(refl, &sd);
                            snprintf(ex, sizeof(ex), "in=%u,out=%u,cb=%u",
                                     sd.InputParameters, sd.OutputParameters, sd.ConstantBuffers);
                            emit_hr("d3dc.reflect.ps_desc", hr, ex);
                            com_release(refl);
                        }
                    }

                    refl = NULL;
                    hr = pRefl(bc, bsz, &SW_GUID_BOGUS, &refl);
                    emit_hr("d3dc.reflect.bad_iid", hr, refl ? "NONNULL" : "NULL");
                    if (refl) com_release(refl);
                    BYTE junk[32] = { 9, 8, 7, 6 };
                    emit_hr("d3dc.reflect.junk", pRefl(junk, sizeof(junk), &SW_IID_ID3D11ShaderReflection, &refl), "-");
                    TRY_HR("d3dc.reflect.null_out", pRefl(bc, bsz, &SW_IID_ID3D11ShaderReflection, NULL));
                }

                if (pStrip) {
                    void *st_b = NULL;
                    hr = pStrip(bc, bsz, 1 /* D3DCOMPILER_STRIP_REFLECTION_DATA */ | 2 /* DEBUG_INFO */, &st_b);
                    snprintf(ex, sizeof(ex), "sz_le=%d,sz_gt0=%d",
                             (st_b && d3d_blob_sz(st_b) <= bsz) ? 1 : 0,
                             d3d_blob_sz(st_b) > 0 ? 1 : 0);
                    emit_hr("d3dc.strip.refl_dbg", hr, ex);
                    if (st_b) com_release(st_b);

                    BYTE junk[32] = { 0 };
                    st_b = NULL;
                    emit_hr("d3dc.strip.junk", pStrip(junk, sizeof(junk), 1, &st_b), "-");
                    if (st_b) com_release(st_b);
                    TRY_HR("d3dc.strip.null_out", pStrip(bc, bsz, 1, NULL));
                }

                if (pGetPart) {
                    void *part = NULL;
                    hr = pGetPart(bc, bsz, 0 /* D3D_BLOB_INPUT_SIGNATURE_BLOB */, 0, &part);
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", d3d_blob_sz(part) > 0 ? 1 : 0);
                    emit_hr("d3dc.part.input_sig", hr, ex);
                    if (part) { com_release(part); part = NULL; }

                    hr = pGetPart(bc, bsz, 1 /* D3D_BLOB_OUTPUT_SIGNATURE_BLOB */, 0, &part);
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", d3d_blob_sz(part) > 0 ? 1 : 0);
                    emit_hr("d3dc.part.output_sig", hr, ex);
                    if (part) { com_release(part); part = NULL; }

                    hr = pGetPart(bc, bsz, 5 /* D3D_BLOB_DEBUG_INFO */, 0, &part);
                    emit_hr("d3dc.part.debug_absent", hr, part ? "NONNULL" : "NULL");
                    if (part) { com_release(part); part = NULL; }

                    BYTE junk[32] = { 0 };
                    emit_hr("d3dc.part.junk", pGetPart(junk, sizeof(junk), 0, 0, &part), "-");
                    TRY_HR("d3dc.part.null_out", pGetPart(bc, bsz, 0, 0, NULL));
                }
            }
            /* Compile VS with debug info + cbuffer, PS 5.0, CS 5.0 */
            static const char hlsl_cb[] =
                "cbuffer CB0 : register(b0) { float4x4 mvp; };\n"
                "float4 main(float4 p : POSITION) : SV_POSITION { return mul(mvp, p); }\n";
            static const char hlsl_cs[] =
                "RWStructuredBuffer<uint> buf : register(u0);\n"
                "[numthreads(1,1,1)] void main(uint3 id : SV_DispatchThreadID) { buf[id.x] = id.x; }\n";

            void *cb_code = NULL, *cb_err = NULL;
            hr = pComp(hlsl_cb, sizeof(hlsl_cb) - 1, "cb.hlsl", NULL, NULL,
                       "main", "vs_5_0", 1 /* D3DCOMPILE_DEBUG */, 0, &cb_code, &cb_err);
            snprintf(ex, sizeof(ex), "code=%s,sz_gt0=%d", cb_code ? "NONNULL" : "NULL", d3d_blob_sz(cb_code) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.vs50_dbg_cb", hr, ex);
            if (cb_err) com_release(cb_err);
            if (cb_code) {
                const void *cbc = d3d_blob_ptr(cb_code);
                SIZE_T cbsz = d3d_blob_sz(cb_code);
                if (pRefl) {
                    typedef HRESULT (STDMETHODCALLTYPE *fn_GetDesc)(void *, SW_D3D11_SHADER_DESC *);
                    void *r2 = NULL;
                    if (SUCCEEDED(pRefl(cbc, cbsz, &SW_IID_ID3D11ShaderReflection, &r2)) && r2) {
                        SW_D3D11_SHADER_DESC sd; memset(&sd, 0, sizeof(sd));
                        hr = COM_FN(fn_GetDesc, r2, 3)(r2, &sd);
                        snprintf(ex, sizeof(ex), "in=%u,out=%u,cb=%u", sd.InputParameters, sd.OutputParameters, sd.ConstantBuffers);
                        emit_hr("d3dc.reflect.vs50_cb_desc", hr, ex);
                        com_release(r2);
                    }
                }
                if (pGetPart) {
                    void *dbg_p = NULL;
                    hr = pGetPart(cbc, cbsz, 5 /* D3D_BLOB_DEBUG_INFO */, 0, &dbg_p);
                    snprintf(ex, sizeof(ex), "sz_gt0=%d", d3d_blob_sz(dbg_p) > 0 ? 1 : 0);
                    emit_hr("d3dc.part.debug_present", hr, ex);
                    if (dbg_p) com_release(dbg_p);
                }
                if (pStrip) {
                    void *str_p = NULL;
                    hr = pStrip(cbc, cbsz, 2 /* DEBUG_INFO */, &str_p);
                    snprintf(ex, sizeof(ex), "smaller=%d", (str_p && d3d_blob_sz(str_p) < cbsz) ? 1 : 0);
                    emit_hr("d3dc.strip.dbg_shrink", hr, ex);
                    if (str_p) com_release(str_p);
                }
                com_release(cb_code);
            }

            void *cs_code = NULL, *cs_err = NULL;
            hr = pComp(hlsl_cs, sizeof(hlsl_cs) - 1, "cs.hlsl", NULL, NULL,
                       "main", "cs_5_0", 0, 0, &cs_code, &cs_err);
            snprintf(ex, sizeof(ex), "code=%s,sz_gt0=%d", cs_code ? "NONNULL" : "NULL", d3d_blob_sz(cs_code) > 0 ? 1 : 0);
            emit_hr("d3dc.compile.cs50", hr, ex);
            if (cs_err) com_release(cs_err);
            if (cs_code) com_release(cs_code);

            if (vs_code) com_release(vs_code);
            if (ps_code) com_release(ps_code);
        }
    }

    /* 6B. GLU (glu32.dll) */
    {
        typedef const unsigned char * (WINAPI *fn_GluStr)(unsigned int);
        typedef int (WINAPI *fn_GluProj)(double, double, double, const double[16], const double[16],
                                         const int[4], double *, double *, double *);

        fn_GluStr  pErr  = (fn_GluStr)gpa(L"glu32.dll", "gluErrorString");
        fn_GluStr  pGetS = (fn_GluStr)gpa(L"glu32.dll", "gluGetString");
        fn_GluProj pProj = (fn_GluProj)gpa(L"glu32.dll", "gluProject");
        fn_GluProj pUnpr = (fn_GluProj)gpa(L"glu32.dll", "gluUnProject");

        if (pErr) {
            static const struct { const char *id; unsigned int code; } ec[] = {
                { "no_error",    0x0000u },
                { "inv_enum",    0x0500u },
                { "inv_val",     0x0501u },
                { "inv_op",      0x0502u },
                { "stack_ovf",   0x0503u },
                { "stack_unf",   0x0504u },
                { "oom",         0x0505u },
                { "glu_enum",    100900u },
                { "glu_val",     100901u },
                { "glu_oom",     100902u },
                { "bogus",       0x9999u },
            };
            for (size_t i = 0; i < CNT(ec); i++) {
                const char *s = (const char *)pErr(ec[i].code);
                char key[48];
                snprintf(key, sizeof(key), "glu.err.%s", ec[i].id);
                if (s) {
                    esc_astr(s, strlen(s), sb, sizeof(sb));
                    emit(key, "NONNULL", "-", sb);
                } else {
                    emit(key, "NULL", "-", "-");
                }
            }
        }

        if (pGetS) {
            const char *v = (const char *)pGetS(100800u /* GLU_VERSION */);
            esc_astr(v ? v : "", v ? strlen(v) : 0, sb, sizeof(sb));
            emit("glu.getstr.version", v ? "NONNULL" : "NULL", "-", v ? sb : "-");

            const char *e = (const char *)pGetS(100801u /* GLU_EXTENSIONS */);
            snprintf(ex, sizeof(ex), "len_ge0=%d", e ? 1 : 0);
            emit("glu.getstr.ext", e ? "NONNULL" : "NULL", "-", ex);

            emit("glu.getstr.zero", pGetS(0) ? "NONNULL" : "NULL", "-", "-");
            emit("glu.getstr.bogus", pGetS(99999u) ? "NONNULL" : "NULL", "-", "-");
        }

        if (pProj && pUnpr) {
            static const double I[16] = {
                1,0,0,0,  0,1,0,0,  0,0,1,0,  0,0,0,1
            };
            static const double Z[16] = { 0 };
            static const double T[16] = {
                2,0,0,0,  0,2,0,0,  0,0,2,0,  0.25,-0.25,0.0,1
            };
            static const int vp[4] = { 0, 0, 800, 600 };
            static const int vp_off[4] = { 100, 50, 640, 480 };
            static const int vp0[4] = { 0, 0, 0, 0 };
            double wx = 0, wy = 0, wz = 0, ox = 0, oy = 0, oz = 0;

            static const struct { const char *id; double x, y, z; } pts[] = {
                { "origin",  0.0,  0.0,  0.0 },
                { "corner", -1.0,  1.0, -1.0 },
                { "far",     1.0, -1.0,  1.0 },
                { "mid",     0.5, -0.5,  0.5 },
            };
            for (size_t i = 0; i < CNT(pts); i++) {
                int r1 = pProj(pts[i].x, pts[i].y, pts[i].z, I, I, vp, &wx, &wy, &wz);
                char key[48];
                snprintf(key, sizeof(key), "glu.proj.%s", pts[i].id);
                snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(wx), q1000(wy), q1000(wz));
                emit_int_fn(key, r1, GLE_SENTINEL, ex);

                int r2 = pUnpr(wx, wy, wz, I, I, vp, &ox, &oy, &oz);
                snprintf(key, sizeof(key), "glu.unproj.%s", pts[i].id);
                snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(ox), q1000(oy), q1000(oz));
                emit_int_fn(key, r2, GLE_SENTINEL, ex);
            }

            /* Non-identity transform roundtrip */
            int rt1 = pProj(0.25, 0.25, 0.0, T, I, vp, &wx, &wy, &wz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(wx), q1000(wy), q1000(wz));
            emit_int_fn("glu.proj.xform", rt1, GLE_SENTINEL, ex);

            int rt2 = pUnpr(wx, wy, wz, T, I, vp, &ox, &oy, &oz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(ox), q1000(oy), q1000(oz));
            emit_int_fn("glu.unproj.xform", rt2, GLE_SENTINEL, ex);

            /* Offset viewport */
            rt1 = pProj(0.0, 0.0, 0.0, I, I, vp_off, &wx, &wy, &wz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(wx), q1000(wy), q1000(wz));
            emit_int_fn("glu.proj.vp_off", rt1, GLE_SENTINEL, ex);
            rt2 = pUnpr(wx, wy, wz, I, I, vp_off, &ox, &oy, &oz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(ox), q1000(oy), q1000(oz));
            emit_int_fn("glu.unproj.vp_off", rt2, GLE_SENTINEL, ex);

            /* Perspective-like projection matrix */
            static const double P[16] = {
                1.0, 0.0,  0.0,  0.0,
                0.0, 1.0,  0.0,  0.0,
                0.0, 0.0, -2.0, -1.0,
                0.0, 0.0, -3.0,  0.0
            };
            rt1 = pProj(0.0, 0.0, -2.0, I, P, vp, &wx, &wy, &wz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(wx), q1000(wy), q1000(wz));
            emit_int_fn("glu.proj.persp", rt1, GLE_SENTINEL, ex);
            rt2 = pUnpr(wx, wy, wz, I, P, vp, &ox, &oy, &oz);
            snprintf(ex, sizeof(ex), "%lld,%lld,%lld", q1000(ox), q1000(oy), q1000(oz));
            emit_int_fn("glu.unproj.persp", rt2, GLE_SENTINEL, ex);

            /* Singular matrix & zero viewport */
            emit_int_fn("glu.proj.singular", pProj(0, 0, 0, I, Z, vp, &wx, &wy, &wz), GLE_SENTINEL, "-");
            emit_int_fn("glu.unproj.singular", pUnpr(400, 300, 0.5, I, Z, vp, &ox, &oy, &oz), GLE_SENTINEL, "-");
            emit_int_fn("glu.unproj.zero_vp", pUnpr(0, 0, 0.5, I, I, vp0, &ox, &oy, &oz), GLE_SENTINEL, "-");
            emit_int_fn("glu.proj.zero_w", pProj(0, 0, 0, I, P, vp, &wx, &wy, &wz), GLE_SENTINEL, "-");
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_pdh();
    probe_sec2_wevt_tdh();
    probe_sec3_ktm_rm_wer_userenv_slc();
    probe_sec4_setup_cm_mscms();
    probe_sec5_rpc_net_norm_hw();
    probe_sec6_d3dcompiler_glu();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
