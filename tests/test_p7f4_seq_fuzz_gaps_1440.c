/*
 * Phase 7 Wave 7.2 Part 4: Differential Multi-Stage Stateful Sequence Fuzzer — Remaining Subsystems.
 *
 * Self-contained, deterministic, dual-arch (x86_64 + i386) and native Win11 (10.0.26100) fuzzer:
 *   Pool 0 (gfx):   d3dcompiler_47, dxgi, d3d11, ddraw, dcomp, opengl32, D3DKMT*, dxcore,
 *                   DirectML, OpenCL, amd_ags / nvapi safe probes
 *   Pool 1 (audio): winmm (waveOut/midiOut/midiIn/mci/time*), dsound, xaudio2_9, msacm32, dmusic
 *   Pool 2 (sysui): loader/SxS ActCtx, dbghelp/debug, ConPTY/console, riched20/msftedit,
 *                   usp10, imm32, clipboard
 *   Pool 3 (netp6): IActiveScript (JScript/VBScript), scrrun (Dictionary/FSO), urlmon,
 *                   httpapi, qwave, rasapi32, esent, CredMan, rstrtmgr, cabinet,
 *                   webauthn, BluetoothAPIs/bthprops, upnp
 *
 * CLI:
 *   --seed <N>      base seed (default 1)
 *   --seeds <K>     seeds per pool (default 32, --heavy sets 200)
 *   --steps <M>     fixed steps per seed (default 0 = 12..28 random per seed)
 *   --heavy         200 seeds per pool
 *   --pool <name>   gfx | audio | sysui | netp6 | all (default all)
 *   --diff-log      emit canonical normalized DIFF lines (fflush after each line)
 *   --regress-only  run deterministic regression checks only
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <dsound.h>
#include <xaudio2.h>
#include <dxgi1_2.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <ddraw.h>
#include <GL/gl.h>
#include <imm.h>
#include <usp10.h>
#include <richedit.h>
#include <dbghelp.h>
#include <wincred.h>
#include <http.h>
#include <qos2.h>
#include <ras.h>
#include <urlmon.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ================================================================== Globals & Logging */

static int g_fails = 0;
static int g_checks = 0;
static int g_diff_log = 0;
static int g_heavy = 0;
static uint64_t g_total_steps = 0;
static DWORD g_pid = 0;
static int g_is_wine_or_titania = 0;
static WCHAR g_tmp_root[MAX_PATH];
static char  g_tmp_root_a[MAX_PATH];
static HWND  g_helper_hwnd = NULL;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct { uint64_t s; } Rng;

static void rng_seed(Rng *r, uint64_t pool_id, uint64_t seed)
{
    uint64_t v = (seed * 0x9E3779B97F4A7C15ULL) ^ ((pool_id + 1ULL) * 0xBF58476D1CE4E5B9ULL);
    r->s = v ? v : 0x94D049BB133111EBULL;
}

static uint64_t rng_next(Rng *r)
{
    uint64_t x = r->s ? r->s : 0x9E3779B97F4A7C15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(Rng *r, uint32_t mod)
{
    return mod ? (uint32_t)(rng_next(r) % mod) : 0u;
}

static void diff_emit(const char *pool, uint64_t seed, int step, const char *op,
                      uint32_t ret, uint32_t gle, const char *state)
{
    if (g_diff_log) {
        printf("DIFF pool=%s seed=%llu step=%d op=%s ret=0x%08x gle=%u state=%s\n",
               pool, (unsigned long long)seed, step, op, ret, gle, state ? state : "-");
        fflush(stdout);
    }
}

static void delete_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            swprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                delete_tree_w(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &nw, NULL) && nw == len);
    CloseHandle(h);
    return ok;
}

static LRESULT CALLBACK helper_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND ensure_helper_hwnd(void)
{
    if (g_helper_hwnd) return g_helper_hwnd;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = helper_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaP7F4HelperWnd";
    wc.style = CS_OWNDC;
    RegisterClassW(&wc);
    g_helper_hwnd = CreateWindowExW(0, wc.lpszClassName, L"p7f4", WS_OVERLAPPEDWINDOW,
                                    0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    return g_helper_hwnd;
}

/* ================================================================== Dynamic ABI Definitions */

static const GUID kIID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_Bogus_    = { 0xDEAD1440, 0xBEEF, 0x4F04, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

/* --- D3DCompiler --- */
static const GUID kIID_ID3D11ShaderReflection_ = { 0x8D536CA1, 0x0CCA, 0x4956, { 0xA8,0x37,0x78,0x69,0x63,0x75,0x55,0x84 } };

typedef HRESULT (WINAPI *pfn_D3DCompile)(LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *,
                                         LPCSTR, LPCSTR, UINT, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *pfn_D3DReflect)(LPCVOID, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *pfn_D3DStripShader)(LPCVOID, SIZE_T, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *pfn_D3DDisassemble)(LPCVOID, SIZE_T, UINT, LPCSTR, ID3DBlob **);
typedef HRESULT (WINAPI *pfn_D3DCreateBlob)(SIZE_T, ID3DBlob **);

/* --- DXGI --- */
static const GUID kIID_IDXGIFactory1_ = { 0x770AAE78, 0xF26F, 0x4DBA, { 0xA8,0x29,0x25,0x3C,0x83,0xD1,0xB3,0x87 } };
static const GUID kIID_IDXGIFactory2_ = { 0x50C83A1C, 0xE072, 0x4C48, { 0x87,0xB0,0x36,0x30,0xFA,0x36,0xA6,0xD0 } };
static const GUID kIID_IDXGIFactory4_ = { 0x1BC6EA02, 0xEF36, 0x464F, { 0xBF,0x0C,0x21,0xCA,0x39,0xE5,0x16,0x8A } };
typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_CreateDXGIFactory2)(UINT, REFIID, void **);

/* --- DDraw --- */
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);

/* --- DirectComposition (C vtables matching Windows 8/10/11 ABI) --- */
static const GUID kIID_IDCompositionDevice_ = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1,0x6F,0x97,0x46,0xCB,0x04,0x07,0xF3 } };
typedef struct IDCompVisualC IDCompVisualC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompVisualC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompVisualC *);
    ULONG   (WINAPI *Release)(IDCompVisualC *);
    HRESULT (WINAPI *SetOffsetXA)(IDCompVisualC *, void *);
    HRESULT (WINAPI *SetOffsetX)(IDCompVisualC *, float);
    HRESULT (WINAPI *SetOffsetYA)(IDCompVisualC *, void *);
    HRESULT (WINAPI *SetOffsetY)(IDCompVisualC *, float);
} IDCompVisualCVtbl;
struct IDCompVisualC { const IDCompVisualCVtbl *v; };

typedef struct IDCompDeviceC IDCompDeviceC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompDeviceC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDCompDeviceC *);
    ULONG   (WINAPI *Release)(IDCompDeviceC *);
    HRESULT (WINAPI *Commit)(IDCompDeviceC *);
    HRESULT (WINAPI *WaitForCommitCompletion)(IDCompDeviceC *);
    HRESULT (WINAPI *GetFrameStatistics)(IDCompDeviceC *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(IDCompDeviceC *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(IDCompDeviceC *, IDCompVisualC **);
} IDCompDeviceCVtbl;
struct IDCompDeviceC { const IDCompDeviceCVtbl *v; };

typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice)(void *, const GUID *, void **);

/* --- D3DKMT --- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef LONG (WINAPI *pfn_D3DKMT)(void *);

/* --- DXCore --- */
static const GUID kIID_IDXCoreAdapterFactory_ = { 0x78EE5945, 0xC36E, 0x4B13, { 0xA6,0x69,0x00,0x5D,0xD1,0x1C,0x0F,0x06 } };
static const GUID kIID_IDXCoreAdapterList_    = { 0x526C7776, 0x40E9, 0x459B, { 0xB7,0x11,0xF3,0x2A,0xD7,0x6D,0xFC,0x28 } };
static const GUID kDXCORE_ADAPTER_ATTR_D3D11_ = { 0x8C47866B, 0x7583, 0x450D, { 0xF0,0xF0,0x6B,0xAD,0xA8,0x95,0xAF,0x4B } };

typedef struct IDXCoreAdapterListC IDXCoreAdapterListC;
typedef struct {
    HRESULT  (WINAPI *QueryInterface)(IDXCoreAdapterListC *, const GUID *, void **);
    ULONG    (WINAPI *AddRef)(IDXCoreAdapterListC *);
    ULONG    (WINAPI *Release)(IDXCoreAdapterListC *);
    HRESULT  (WINAPI *GetAdapter)(IDXCoreAdapterListC *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(IDXCoreAdapterListC *);
    BOOL     (WINAPI *IsStale)(IDXCoreAdapterListC *);
} IDXCoreAdapterListCVtbl;
struct IDXCoreAdapterListC { const IDXCoreAdapterListCVtbl *v; };

typedef struct IDXCoreAdapterFactoryC IDXCoreAdapterFactoryC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapterFactoryC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapterFactoryC *);
    ULONG   (WINAPI *Release)(IDXCoreAdapterFactoryC *);
    HRESULT (WINAPI *CreateAdapterList)(IDXCoreAdapterFactoryC *, uint32_t, const GUID *, const GUID *, void **);
} IDXCoreAdapterFactoryCVtbl;
struct IDXCoreAdapterFactoryC { const IDXCoreAdapterFactoryCVtbl *v; };

typedef HRESULT (WINAPI *pfn_DXCoreCreateAdapterFactory)(const GUID *, void **);

/* --- DirectML & D3D12 --- */
static const GUID kIID_ID3D12Device_          = { 0x189819F1, 0x1DB6, 0x4B57, { 0xBE,0x54,0x18,0x21,0x33,0x9B,0x85,0xF7 } };
static const GUID kIID_IDMLDevice_            = { 0x6DBD6437, 0x96FD, 0x423F, { 0xA9,0x8C,0xAE,0x5E,0x7C,0x2A,0x57,0x3F } };
static const GUID kIID_IDMLOperator_          = { 0x26CAAE7A, 0x3081, 0x4633, { 0x95,0x81,0x22,0x6F,0xBE,0x57,0x69,0x4D } };
static const GUID kIID_IDMLCompiledOperator_  = { 0x6B15E56A, 0xBF5C, 0x4902, { 0x92,0xD8,0xDA,0x3A,0x65,0x0A,0xFE,0xA4 } };

typedef struct {
    uint32_t DataType;
    uint32_t Flags;
    uint32_t DimensionCount;
    const uint32_t *Sizes;
    const uint32_t *Strides;
    uint64_t TotalTensorSizeInBytes;
    uint32_t GuaranteedBaseOffsetAlignment;
} DML_BUF_TENSOR_DESC_;
typedef struct { uint32_t Type; const void *Desc; } DML_TENSOR_DESC_;
typedef struct { uint32_t Type; const void *Desc; } DML_OP_DESC_;
typedef struct { const DML_TENSOR_DESC_ *In; const DML_TENSOR_DESC_ *Out; const void *SB; } DML_ID_DESC_;

typedef struct IDMLDeviceC IDMLDeviceC;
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
} IDMLDeviceCVtbl;
struct IDMLDeviceC { const IDMLDeviceCVtbl *v; };

typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
typedef HRESULT (WINAPI *pfn_D3D12CreateDevice)(IUnknown *, D3D_FEATURE_LEVEL, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_DMLCreateDevice)(void *, uint32_t, const GUID *, void **);

typedef struct { const void *vtbl; LONG refs; } MockD3D12Dev_;
static HRESULT WINAPI mock_d3d12_qi(void *self, const GUID *iid, void **out)
{
    MockD3D12Dev_ *d = (MockD3D12Dev_ *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (!memcmp(iid, &kIID_IUnknown_, 16) || !memcmp(iid, &kIID_ID3D12Device_, 16)) {
        InterlockedIncrement(&d->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d12_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev_ *)self)->refs); }
static ULONG WINAPI mock_d3d12_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev_ *)self)->refs); }
static const void *g_mock_d3d12_vtbl[] = { (void *)mock_d3d12_qi, (void *)mock_d3d12_addref, (void *)mock_d3d12_release };

/* --- OpenCL / AMD AGS / NVAPI --- */
typedef int32_t (WINAPI *pfn_clGetPlatformIDs)(uint32_t, void **, uint32_t *);
typedef int (__cdecl *pfn_agsGetVersionNumber)(void);
typedef int (__cdecl *pfn_agsCheckDriverVersion)(const char *, unsigned);
typedef void *(__cdecl *pfn_nvapi_QueryInterface)(uint32_t);
typedef int (__cdecl *pfn_nvapi_void)(void);

/* --- Audio dynamic APIs --- */
typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef DWORD (WINAPI *pfn_acmGetVersion)(void);
typedef MMRESULT (WINAPI *pfn_acmMetrics)(HACMOBJ, UINT, LPVOID);
typedef MMRESULT (WINAPI *pfn_acmFormatSuggest)(HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, DWORD, DWORD);
typedef MMRESULT (WINAPI *pfn_acmStreamOpen)(LPHACMSTREAM, HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, LPWAVEFILTER, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *pfn_acmStreamClose)(HACMSTREAM, DWORD);

static const GUID kCLSID_DirectMusic_            = { 0x636B9F10, 0x0C7D, 0x11D1, { 0x95,0xB2,0x00,0x20,0xAF,0xDC,0x74,0x21 } };
static const GUID kCLSID_DirectMusicLoader_      = { 0xD2AC2892, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID kCLSID_DirectMusicPerformance_ = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID kIID_IDirectMusic_             = { 0x6536115A, 0x7B2D, 0x11D2, { 0xBA,0x18,0x00,0x00,0xF8,0x75,0xAC,0x12 } };
static const GUID kIID_IDirectMusicLoader_       = { 0x2FFAACA2, 0x5DCA, 0x11D2, { 0xAF,0xA6,0x00,0xAA,0x00,0x24,0xD8,0xB6 } };
static const GUID kIID_IDirectMusicPerformance_  = { 0x07D43D03, 0x6523, 0x11D2, { 0x87,0x1D,0x00,0x60,0x08,0x93,0xB1,0xBD } };

/* --- ConPTY / dbghelp / usp10 --- */
typedef void *HPCON_;
typedef HRESULT (WINAPI *pfn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, HPCON_ *);
typedef HRESULT (WINAPI *pfn_ResizePseudoConsole)(HPCON_, COORD);
typedef void    (WINAPI *pfn_ClosePseudoConsole)(HPCON_);

typedef BOOL   (WINAPI *pfn_SymInitializeW)(HANDLE, PCWSTR, BOOL);
typedef DWORD  (WINAPI *pfn_SymSetOptions)(DWORD);
typedef DWORD64(WINAPI *pfn_SymLoadModuleExW)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, void *, DWORD);
typedef BOOL   (WINAPI *pfn_SymFromNameW)(HANDLE, PCWSTR, PSYMBOL_INFOW);
typedef BOOL   (WINAPI *pfn_SymCleanup)(HANDLE);
typedef PIMAGE_NT_HEADERS (WINAPI *pfn_ImageNtHeader)(PVOID);
typedef DWORD  (WINAPI *pfn_UnDecorateSymbolName)(PCSTR, PSTR, DWORD, DWORD);

typedef HRESULT (WINAPI *pfn_ScriptItemize)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
typedef HRESULT (WINAPI *pfn_ScriptShape)(HDC, SCRIPT_CACHE *, const WCHAR *, int, int, SCRIPT_ANALYSIS *, WORD *, WORD *, SCRIPT_VISATTR *, int *);
typedef HRESULT (WINAPI *pfn_ScriptPlace)(HDC, SCRIPT_CACHE *, const WORD *, int, const SCRIPT_VISATTR *, SCRIPT_ANALYSIS *, int *, GOFFSET *, ABC *);
typedef HRESULT (WINAPI *pfn_ScriptFreeCache)(SCRIPT_CACHE *);

/* --- ActiveScript / scrrun / urlmon --- */
static const GUID kCLSID_JScript_  = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID kCLSID_VBScript_ = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID kIID_IActiveScript_     = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IActiveScriptSite_ = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID kIID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

typedef struct IActiveScriptC IActiveScriptC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptC *);
    ULONG   (WINAPI *Release)(IActiveScriptC *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScriptC *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScriptC *, const GUID *, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScriptC *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScriptC *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScriptC *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScriptC *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScriptC *, const GUID *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScriptC *, LPCOLESTR, IDispatch **);
} IActiveScriptCVtbl;
struct IActiveScriptC { const IActiveScriptCVtbl *v; };

typedef struct IActiveScriptParseC IActiveScriptParseC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParseC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParseC *);
    ULONG   (WINAPI *Release)(IActiveScriptParseC *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParseC *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParseC *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParseC *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseCVtbl;
struct IActiveScriptParseC { const IActiveScriptParseCVtbl *v; };

/* Minimal silent IActiveScriptSite so error scripts never show dialogs on Win11 */
typedef struct { const void *vtbl; } SilentScriptSite;
static HRESULT WINAPI sss_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (!memcmp(iid, &kIID_IUnknown_, 16) || !memcmp(iid, &kIID_IActiveScriptSite_, 16)) { *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI sss_ref(void *self) { (void)self; return 1; }
static HRESULT WINAPI sss_lcid(void *self, LCID *l) { (void)self; if (l) *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI sss_item(void *self, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI sss_ver(void *self, BSTR *v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sss_term(void *self, const VARIANT *r, const EXCEPINFO *e) { (void)self; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI sss_state(void *self, LONG s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI sss_err(void *self, void *e) { (void)self; (void)e; return S_OK; }
static HRESULT WINAPI sss_enter(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI sss_leave(void *self) { (void)self; return S_OK; }
static const void *g_sss_vtbl[] = {
    (void *)sss_qi, (void *)sss_ref, (void *)sss_ref, (void *)sss_lcid, (void *)sss_item,
    (void *)sss_ver, (void *)sss_term, (void *)sss_state, (void *)sss_err, (void *)sss_enter, (void *)sss_leave
};
static SilentScriptSite g_script_site = { g_sss_vtbl };

static const GUID kCLSID_Dictionary_       = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kIID_IDictionary_        = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID kCLSID_FileSystemObject_ = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89,0x40,0x00,0xA0,0xC9,0x05,0x42,0x28 } };
static const GUID kIID_IFileSystem3_       = { 0x2A0B9D10, 0x4B87, 0x11D3, { 0xA9,0x7A,0x00,0x10,0x4B,0x36,0x5C,0x9F } };

typedef struct IDictionaryC IDictionaryC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDictionaryC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDictionaryC *);
    ULONG   (WINAPI *Release)(IDictionaryC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDictionaryC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDictionaryC *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDictionaryC *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDictionaryC *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(IDictionaryC *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(IDictionaryC *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(IDictionaryC *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(IDictionaryC *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(IDictionaryC *, LONG *);
    HRESULT (WINAPI *Exists)(IDictionaryC *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(IDictionaryC *, VARIANT *);
    HRESULT (WINAPI *put_Key)(IDictionaryC *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(IDictionaryC *, VARIANT *);
    HRESULT (WINAPI *Remove)(IDictionaryC *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(IDictionaryC *);
} IDictionaryCVtbl;
struct IDictionaryC { const IDictionaryCVtbl *v; };

typedef struct ITextStreamC ITextStreamC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextStreamC *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITextStreamC *);
    ULONG   (WINAPI *Release)(ITextStreamC *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextStreamC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextStreamC *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextStreamC *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextStreamC *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(ITextStreamC *, LONG *);
    HRESULT (WINAPI *get_Column)(ITextStreamC *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(ITextStreamC *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(ITextStreamC *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(ITextStreamC *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(ITextStreamC *, BSTR *);
    HRESULT (WINAPI *ReadAll)(ITextStreamC *, BSTR *);
    HRESULT (WINAPI *Write)(ITextStreamC *, BSTR);
    HRESULT (WINAPI *WriteLine)(ITextStreamC *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(ITextStreamC *, LONG);
    HRESULT (WINAPI *Skip)(ITextStreamC *, LONG);
    HRESULT (WINAPI *SkipLine)(ITextStreamC *);
    HRESULT (WINAPI *Close)(ITextStreamC *);
} ITextStreamCVtbl;
struct ITextStreamC { const ITextStreamCVtbl *v; };

typedef struct IFileSystem3C IFileSystem3C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFileSystem3C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IFileSystem3C *);
    ULONG   (WINAPI *Release)(IFileSystem3C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFileSystem3C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFileSystem3C *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IFileSystem3C *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFileSystem3C *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Drives)(IFileSystem3C *, void **);
    HRESULT (WINAPI *BuildPath)(IFileSystem3C *, BSTR, BSTR, BSTR *);
    HRESULT (WINAPI *GetDriveName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetParentFolderName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetFileName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetBaseName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetExtensionName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAbsolutePathName)(IFileSystem3C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetTempName)(IFileSystem3C *, BSTR *);
    HRESULT (WINAPI *DriveExists)(IFileSystem3C *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FileExists)(IFileSystem3C *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FolderExists)(IFileSystem3C *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *GetDrive)(IFileSystem3C *, BSTR, void **);
    HRESULT (WINAPI *GetFile)(IFileSystem3C *, BSTR, void **);
    HRESULT (WINAPI *GetFolder)(IFileSystem3C *, BSTR, void **);
    HRESULT (WINAPI *GetSpecialFolder)(IFileSystem3C *, LONG, void **);
    HRESULT (WINAPI *DeleteFile)(IFileSystem3C *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *DeleteFolder)(IFileSystem3C *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *MoveFile)(IFileSystem3C *, BSTR, BSTR);
    HRESULT (WINAPI *MoveFolder)(IFileSystem3C *, BSTR, BSTR);
    HRESULT (WINAPI *CopyFile)(IFileSystem3C *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CopyFolder)(IFileSystem3C *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CreateFolder)(IFileSystem3C *, BSTR, void **);
    HRESULT (WINAPI *CreateTextFile)(IFileSystem3C *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStreamC **);
    HRESULT (WINAPI *OpenTextFile)(IFileSystem3C *, BSTR, LONG, VARIANT_BOOL, LONG, ITextStreamC **);
} IFileSystem3CVtbl;
struct IFileSystem3C { const IFileSystem3CVtbl *v; };

typedef HRESULT (WINAPI *pfn_CreateURLMonikerEx)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
typedef HRESULT (WINAPI *pfn_CoInternetCombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
typedef HRESULT (WINAPI *pfn_FindMimeFromData)(LPBC, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
typedef HRESULT (WINAPI *pfn_IsValidURL)(LPBC, LPCWSTR, DWORD);

/* --- httpapi / qwave / rasapi32 / esent / rstrtmgr / cabinet / webauthn / bt / upnp --- */
typedef ULONG (WINAPI *pfn_HttpInitialize)(HTTPAPI_VERSION, ULONG, PVOID);
typedef ULONG (WINAPI *pfn_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *pfn_HttpCreateServerSession)(HTTPAPI_VERSION, PHTTP_SERVER_SESSION_ID, ULONG);
typedef ULONG (WINAPI *pfn_HttpCloseServerSession)(HTTP_SERVER_SESSION_ID);
typedef ULONG (WINAPI *pfn_HttpCreateUrlGroup)(HTTP_SERVER_SESSION_ID, PHTTP_URL_GROUP_ID, ULONG);
typedef ULONG (WINAPI *pfn_HttpCloseUrlGroup)(HTTP_URL_GROUP_ID);

typedef BOOL  (WINAPI *pfn_QOSCreateHandle)(PQOS_VERSION, PHANDLE);
typedef BOOL  (WINAPI *pfn_QOSCloseHandle)(HANDLE);

typedef DWORD (WINAPI *pfn_RasEnumEntriesW)(LPCWSTR, LPCWSTR, LPRASENTRYNAMEW, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pfn_RasEnumConnectionsW)(LPRASCONNW, LPDWORD, LPDWORD);

typedef LONG  (WINAPI *pfn_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG  (WINAPI *pfn_JetTerm)(ULONG_PTR);

typedef DWORD (WINAPI *pfn_RmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pfn_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, const void *, UINT, LPCWSTR *);
typedef DWORD (WINAPI *pfn_RmGetList)(DWORD, UINT *, UINT *, void *, LPDWORD);
typedef DWORD (WINAPI *pfn_RmEndSession)(DWORD);

typedef struct { int oper; int type; BOOL error; } CAB_ERF_;
#ifndef _WIN64
#pragma pack(push, 4)
#endif
typedef struct {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
} CAB_CCAB_;
#ifndef _WIN64
#pragma pack(pop)
#endif

typedef void *(__cdecl *fdi_alloc_t)(ULONG);
typedef void  (__cdecl *fdi_free_t)(void *);
typedef INT_PTR (__cdecl *fdi_open_t)(char *, int, int);
typedef UINT  (__cdecl *fdi_rw_t)(INT_PTR, void *, UINT);
typedef int   (__cdecl *fdi_close_t)(INT_PTR);
typedef LONG  (__cdecl *fdi_seek_t)(INT_PTR, LONG, int);
typedef void *(__cdecl *pfn_FDICreate)(fdi_alloc_t, fdi_free_t, fdi_open_t, fdi_rw_t, fdi_rw_t, fdi_close_t, fdi_seek_t, int, CAB_ERF_ *);
typedef BOOL  (__cdecl *pfn_FDIDestroy)(void *);

typedef int     (__cdecl *fci_fp_t)(CAB_CCAB_ *, char *, LONG, BOOL, void *);
typedef INT_PTR (__cdecl *fci_open_t)(char *, int, int, int *, void *);
typedef UINT    (__cdecl *fci_rw_t)(INT_PTR, void *, UINT, int *, void *);
typedef int     (__cdecl *fci_close_t)(INT_PTR, int *, void *);
typedef LONG    (__cdecl *fci_seek_t)(INT_PTR, LONG, int, int *, void *);
typedef int     (__cdecl *fci_del_t)(char *, int *, void *);
typedef BOOL    (__cdecl *fci_tmp_t)(char *, int, void *);
typedef void *(__cdecl *pfn_FCICreate)(CAB_ERF_ *, fci_fp_t, fdi_alloc_t, fdi_free_t, fci_open_t, fci_rw_t, fci_rw_t, fci_close_t, fci_seek_t, fci_del_t, fci_tmp_t, CAB_CCAB_ *, void *);
typedef BOOL  (__cdecl *pfn_FCIDestroy)(void *);

typedef DWORD   (WINAPI *pfn_WebAuthNGetApiVersionNumber)(void);
typedef HRESULT (WINAPI *pfn_WebAuthNIsUvpa)(BOOL *);

typedef struct { DWORD dwSize; } BT_FIND_RADIO_PARAMS_;
typedef HANDLE (WINAPI *pfn_BluetoothFindFirstRadio)(const BT_FIND_RADIO_PARAMS_ *, HANDLE *);
typedef BOOL   (WINAPI *pfn_BluetoothFindRadioClose)(HANDLE);

static const GUID kCLSID_UPnPDeviceFinder_ = { 0xE2085F28, 0xFEB7, 0x404A, { 0xB8,0xE7,0xE6,0x59,0xBD,0xEA,0xAA,0x02 } };
static const GUID kIID_IUPnPDeviceFinder_  = { 0xADDA3D55, 0x6F72, 0x4319, { 0xBF,0xF9,0x18,0x60,0x0A,0x53,0x9B,0x10 } };

/* CDECL callbacks for cabinet FDI/FCI */
static void *__cdecl cab_alloc(ULONG cb) { return malloc(cb ? cb : 1); }
static void  __cdecl cab_free(void *p)   { free(p); }
static INT_PTR __cdecl fdi_open(char *p, int f, int m) { (void)p; (void)f; (void)m; return -1; }
static UINT  __cdecl fdi_rw(INT_PTR h, void *b, UINT c) { (void)h; (void)b; (void)c; return (UINT)-1; }
static int   __cdecl fdi_close(INT_PTR h) { (void)h; return 0; }
static LONG  __cdecl fdi_seek(INT_PTR h, LONG d, int o) { (void)h; (void)d; (void)o; return -1; }
static LONG g_fci_tmp_seq = 0;
static int   __cdecl fci_fp(CAB_CCAB_ *c, char *f, LONG cb, BOOL cont, void *pv) { (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static INT_PTR __cdecl fci_open_fail(char *p, int f, int m, int *e, void *pv) { (void)p; (void)f; (void)m; (void)pv; if (e) *e = 2; return -1; }
static INT_PTR __cdecl fci_open(char *p, int f, int m, int *e, void *pv)
{
    (void)m; (void)pv;
    DWORD disp = (f & 0x0100 /* _O_CREAT */)
        ? ((f & 0x0400 /* _O_EXCL */) ? CREATE_NEW : ((f & 0x0200 /* _O_TRUNC */) ? CREATE_ALWAYS : OPEN_ALWAYS))
        : OPEN_EXISTING;
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { if (e) *e = (int)GetLastError(); return -1; }
    return (INT_PTR)h;
}
static UINT  __cdecl fci_read(INT_PTR h, void *b, UINT c, int *e, void *pv)
{
    (void)pv;
    DWORD got = 0;
    if (!ReadFile((HANDLE)h, b, c, &got, NULL)) { if (e) *e = (int)GetLastError(); return (UINT)-1; }
    return got;
}
static UINT  __cdecl fci_write(INT_PTR h, void *b, UINT c, int *e, void *pv)
{
    (void)pv;
    DWORD put = 0;
    if (!WriteFile((HANDLE)h, b, c, &put, NULL)) { if (e) *e = (int)GetLastError(); return (UINT)-1; }
    return put;
}
static int   __cdecl fci_close(INT_PTR h, int *e, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)h)) { if (e) *e = (int)GetLastError(); return -1; }
    return 0;
}
static LONG  __cdecl fci_seek(INT_PTR h, LONG d, int o, int *e, void *pv)
{
    (void)pv;
    DWORD r = SetFilePointer((HANDLE)h, d, NULL, (DWORD)o);
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { if (e) *e = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int   __cdecl fci_del(char *p, int *e, void *pv)
{
    (void)pv;
    if (!DeleteFileA(p)) { if (e) *e = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL  __cdecl fci_tmp(char *buf, int cb, void *pv)
{
    (void)pv;
    if (!buf || cb < 16) return FALSE;
    LONG seq = InterlockedIncrement(&g_fci_tmp_seq);
    int n = snprintf(buf, (size_t)cb, "%s\\fci_tmp_%ld.bin", g_tmp_root_a, (long)seq);
    return (n > 0 && n < cb) ? TRUE : FALSE;
}

/* ================================================================== Dynamic API Table */

typedef struct {
    /* Pool 0 */
    pfn_D3DCompile             D3DCompile;
    pfn_D3DReflect             D3DReflect;
    pfn_D3DStripShader         D3DStripShader;
    pfn_D3DDisassemble         D3DDisassemble;
    pfn_D3DCreateBlob          D3DCreateBlob;
    pfn_CreateDXGIFactory1     CreateDXGIFactory1;
    pfn_CreateDXGIFactory2     CreateDXGIFactory2;
    pfn_D3D11CreateDevice      D3D11CreateDevice;
    pfn_DirectDrawCreateEx     DirectDrawCreateEx;
    pfn_DCompositionCreateDevice DCompositionCreateDevice;
    pfn_D3DKMT                 D3DKMTEnumAdapters2;
    pfn_D3DKMT                 D3DKMTQueryAdapterInfo;
    pfn_D3DKMT                 D3DKMTCloseAdapter;
    pfn_DXCoreCreateAdapterFactory DXCoreCreateAdapterFactory;
    pfn_D3D12CreateDevice      D3D12CreateDevice;
    pfn_DMLCreateDevice        DMLCreateDevice;
    pfn_clGetPlatformIDs       clGetPlatformIDs;
    pfn_agsGetVersionNumber    agsGetVersionNumber;
    pfn_agsCheckDriverVersion  agsCheckDriverVersion;
    pfn_nvapi_QueryInterface   nvapi_QueryInterface;
    /* Pool 1 */
    pfn_DirectSoundCreate8     DirectSoundCreate8;
    pfn_XAudio2Create          XAudio2Create;
    pfn_acmGetVersion          acmGetVersion;
    pfn_acmMetrics             acmMetrics;
    pfn_acmFormatSuggest       acmFormatSuggest;
    pfn_acmStreamOpen          acmStreamOpen;
    pfn_acmStreamClose         acmStreamClose;
    /* Pool 2 */
    pfn_CreatePseudoConsole    CreatePseudoConsole;
    pfn_ResizePseudoConsole    ResizePseudoConsole;
    pfn_ClosePseudoConsole     ClosePseudoConsole;
    pfn_SymInitializeW         SymInitializeW;
    pfn_SymSetOptions          SymSetOptions;
    pfn_SymLoadModuleExW       SymLoadModuleExW;
    pfn_SymFromNameW           SymFromNameW;
    pfn_SymCleanup             SymCleanup;
    pfn_ImageNtHeader          ImageNtHeader;
    pfn_UnDecorateSymbolName   UnDecorateSymbolName;
    pfn_ScriptItemize          ScriptItemize;
    pfn_ScriptShape            ScriptShape;
    pfn_ScriptPlace            ScriptPlace;
    pfn_ScriptFreeCache        ScriptFreeCache;
    int                        has_msftedit;
    int                        has_riched20;
    /* Pool 3 */
    pfn_CreateURLMonikerEx     CreateURLMonikerEx;
    pfn_CoInternetCombineUrl   CoInternetCombineUrl;
    pfn_FindMimeFromData       FindMimeFromData;
    pfn_IsValidURL             IsValidURL;
    pfn_HttpInitialize         HttpInitialize;
    pfn_HttpTerminate          HttpTerminate;
    pfn_HttpCreateServerSession HttpCreateServerSession;
    pfn_HttpCloseServerSession HttpCloseServerSession;
    pfn_HttpCreateUrlGroup     HttpCreateUrlGroup;
    pfn_HttpCloseUrlGroup      HttpCloseUrlGroup;
    pfn_QOSCreateHandle        QOSCreateHandle;
    pfn_QOSCloseHandle         QOSCloseHandle;
    pfn_RasEnumEntriesW        RasEnumEntriesW;
    pfn_RasEnumConnectionsW    RasEnumConnectionsW;
    pfn_JetCreateInstanceW     JetCreateInstanceW;
    pfn_JetTerm                JetTerm;
    pfn_RmStartSession         RmStartSession;
    pfn_RmRegisterResources    RmRegisterResources;
    pfn_RmGetList              RmGetList;
    pfn_RmEndSession           RmEndSession;
    pfn_FDICreate              FDICreate;
    pfn_FDIDestroy             FDIDestroy;
    pfn_FCICreate              FCICreate;
    pfn_FCIDestroy             FCIDestroy;
    pfn_WebAuthNGetApiVersionNumber WebAuthNGetApiVersionNumber;
    pfn_WebAuthNIsUvpa         WebAuthNIsUvpa;
    pfn_BluetoothFindFirstRadio BluetoothFindFirstRadio;
    pfn_BluetoothFindRadioClose BluetoothFindRadioClose;
} DynApis;

static DynApis g_api;

static void init_dyn_apis(void)
{
    HMODULE h;
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    HMODULE hnt  = GetModuleHandleA("ntdll.dll");
    g_is_wine_or_titania = (hnt && GetProcAddress(hnt, "wine_get_version") != NULL) ? 1 : 0;

    if ((h = LoadLibraryA("d3dcompiler_47.dll")) != NULL) {
        g_api.D3DCompile     = (pfn_D3DCompile)(void *)GetProcAddress(h, "D3DCompile");
        g_api.D3DReflect     = (pfn_D3DReflect)(void *)GetProcAddress(h, "D3DReflect");
        g_api.D3DStripShader = (pfn_D3DStripShader)(void *)GetProcAddress(h, "D3DStripShader");
        g_api.D3DDisassemble = (pfn_D3DDisassemble)(void *)GetProcAddress(h, "D3DDisassemble");
        g_api.D3DCreateBlob  = (pfn_D3DCreateBlob)(void *)GetProcAddress(h, "D3DCreateBlob");
    }
    if ((h = LoadLibraryA("dxgi.dll")) != NULL) {
        g_api.CreateDXGIFactory1 = (pfn_CreateDXGIFactory1)(void *)GetProcAddress(h, "CreateDXGIFactory1");
        g_api.CreateDXGIFactory2 = (pfn_CreateDXGIFactory2)(void *)GetProcAddress(h, "CreateDXGIFactory2");
    }
    if ((h = LoadLibraryA("d3d11.dll")) != NULL) {
        g_api.D3D11CreateDevice = (pfn_D3D11CreateDevice)(void *)GetProcAddress(h, "D3D11CreateDevice");
    }
    if ((h = LoadLibraryA("ddraw.dll")) != NULL) {
        g_api.DirectDrawCreateEx = (pfn_DirectDrawCreateEx)(void *)GetProcAddress(h, "DirectDrawCreateEx");
    }
    if ((h = LoadLibraryA("dcomp.dll")) != NULL) {
        g_api.DCompositionCreateDevice = (pfn_DCompositionCreateDevice)(void *)GetProcAddress(h, "DCompositionCreateDevice");
    }
    h = LoadLibraryA("gdi32.dll");
    if (h) {
        g_api.D3DKMTEnumAdapters2   = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTEnumAdapters2");
        g_api.D3DKMTQueryAdapterInfo = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTQueryAdapterInfo");
        g_api.D3DKMTCloseAdapter    = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTCloseAdapter");
    }
    if (!g_api.D3DKMTEnumAdapters2 && (h = LoadLibraryA("win32u.dll")) != NULL) {
        g_api.D3DKMTEnumAdapters2   = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTEnumAdapters2");
        g_api.D3DKMTQueryAdapterInfo = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTQueryAdapterInfo");
        g_api.D3DKMTCloseAdapter    = (pfn_D3DKMT)(void *)GetProcAddress(h, "D3DKMTCloseAdapter");
    }
    if ((h = LoadLibraryA("dxcore.dll")) != NULL) {
        g_api.DXCoreCreateAdapterFactory = (pfn_DXCoreCreateAdapterFactory)(void *)GetProcAddress(h, "DXCoreCreateAdapterFactory");
    }
    if ((h = LoadLibraryA("d3d12.dll")) != NULL) {
        g_api.D3D12CreateDevice = (pfn_D3D12CreateDevice)(void *)GetProcAddress(h, "D3D12CreateDevice");
    }
    if ((h = LoadLibraryA("DirectML.dll")) != NULL) {
        g_api.DMLCreateDevice = (pfn_DMLCreateDevice)(void *)GetProcAddress(h, "DMLCreateDevice");
    }
    if ((h = LoadLibraryA("OpenCL.dll")) != NULL) {
        g_api.clGetPlatformIDs = (pfn_clGetPlatformIDs)(void *)GetProcAddress(h, "clGetPlatformIDs");
    }
    if ((h = LoadLibraryA(sizeof(void *) == 8 ? "amd_ags_x64.dll" : "amd_ags_x86.dll")) != NULL) {
        g_api.agsGetVersionNumber   = (pfn_agsGetVersionNumber)(void *)GetProcAddress(h, "agsGetVersionNumber");
        g_api.agsCheckDriverVersion = (pfn_agsCheckDriverVersion)(void *)GetProcAddress(h, "agsCheckDriverVersion");
    }
    if ((h = LoadLibraryA(sizeof(void *) == 8 ? "nvapi64.dll" : "nvapi.dll")) != NULL) {
        g_api.nvapi_QueryInterface = (pfn_nvapi_QueryInterface)(void *)GetProcAddress(h, "nvapi_QueryInterface");
    }

    /* Pool 1 */
    if ((h = LoadLibraryA("dsound.dll")) != NULL) {
        g_api.DirectSoundCreate8 = (pfn_DirectSoundCreate8)(void *)GetProcAddress(h, "DirectSoundCreate8");
    }
    if ((h = LoadLibraryA("xaudio2_9.dll")) != NULL) {
        g_api.XAudio2Create = (pfn_XAudio2Create)(void *)GetProcAddress(h, "XAudio2Create");
    }
    if ((h = LoadLibraryA("msacm32.dll")) != NULL) {
        g_api.acmGetVersion    = (pfn_acmGetVersion)(void *)GetProcAddress(h, "acmGetVersion");
        g_api.acmMetrics       = (pfn_acmMetrics)(void *)GetProcAddress(h, "acmMetrics");
        g_api.acmFormatSuggest = (pfn_acmFormatSuggest)(void *)GetProcAddress(h, "acmFormatSuggest");
        g_api.acmStreamOpen    = (pfn_acmStreamOpen)(void *)GetProcAddress(h, "acmStreamOpen");
        g_api.acmStreamClose   = (pfn_acmStreamClose)(void *)GetProcAddress(h, "acmStreamClose");
    }

    /* Pool 2 */
    if (hk32) {
        g_api.CreatePseudoConsole = (pfn_CreatePseudoConsole)(void *)GetProcAddress(hk32, "CreatePseudoConsole");
        g_api.ResizePseudoConsole = (pfn_ResizePseudoConsole)(void *)GetProcAddress(hk32, "ResizePseudoConsole");
        g_api.ClosePseudoConsole  = (pfn_ClosePseudoConsole)(void *)GetProcAddress(hk32, "ClosePseudoConsole");
    }
    if ((h = LoadLibraryA("dbghelp.dll")) != NULL) {
        g_api.SymInitializeW       = (pfn_SymInitializeW)(void *)GetProcAddress(h, "SymInitializeW");
        g_api.SymSetOptions        = (pfn_SymSetOptions)(void *)GetProcAddress(h, "SymSetOptions");
        g_api.SymLoadModuleExW     = (pfn_SymLoadModuleExW)(void *)GetProcAddress(h, "SymLoadModuleExW");
        g_api.SymFromNameW         = (pfn_SymFromNameW)(void *)GetProcAddress(h, "SymFromNameW");
        g_api.SymCleanup           = (pfn_SymCleanup)(void *)GetProcAddress(h, "SymCleanup");
        g_api.ImageNtHeader        = (pfn_ImageNtHeader)(void *)GetProcAddress(h, "ImageNtHeader");
        g_api.UnDecorateSymbolName = (pfn_UnDecorateSymbolName)(void *)GetProcAddress(h, "UnDecorateSymbolName");
    }
    if ((h = LoadLibraryA("usp10.dll")) != NULL) {
        g_api.ScriptItemize   = (pfn_ScriptItemize)(void *)GetProcAddress(h, "ScriptItemize");
        g_api.ScriptShape     = (pfn_ScriptShape)(void *)GetProcAddress(h, "ScriptShape");
        g_api.ScriptPlace     = (pfn_ScriptPlace)(void *)GetProcAddress(h, "ScriptPlace");
        g_api.ScriptFreeCache = (pfn_ScriptFreeCache)(void *)GetProcAddress(h, "ScriptFreeCache");
    }
    if (LoadLibraryA("msftedit.dll") != NULL) g_api.has_msftedit = 1;
    if (LoadLibraryA("riched20.dll") != NULL) g_api.has_riched20 = 1;

    /* Pool 3 */
    if ((h = LoadLibraryA("urlmon.dll")) != NULL) {
        g_api.CreateURLMonikerEx   = (pfn_CreateURLMonikerEx)(void *)GetProcAddress(h, "CreateURLMonikerEx");
        g_api.CoInternetCombineUrl = (pfn_CoInternetCombineUrl)(void *)GetProcAddress(h, "CoInternetCombineUrl");
        g_api.FindMimeFromData     = (pfn_FindMimeFromData)(void *)GetProcAddress(h, "FindMimeFromData");
        g_api.IsValidURL           = (pfn_IsValidURL)(void *)GetProcAddress(h, "IsValidURL");
    }
    if ((h = LoadLibraryA("httpapi.dll")) != NULL) {
        g_api.HttpInitialize          = (pfn_HttpInitialize)(void *)GetProcAddress(h, "HttpInitialize");
        g_api.HttpTerminate           = (pfn_HttpTerminate)(void *)GetProcAddress(h, "HttpTerminate");
        g_api.HttpCreateServerSession = (pfn_HttpCreateServerSession)(void *)GetProcAddress(h, "HttpCreateServerSession");
        g_api.HttpCloseServerSession  = (pfn_HttpCloseServerSession)(void *)GetProcAddress(h, "HttpCloseServerSession");
        g_api.HttpCreateUrlGroup      = (pfn_HttpCreateUrlGroup)(void *)GetProcAddress(h, "HttpCreateUrlGroup");
        g_api.HttpCloseUrlGroup       = (pfn_HttpCloseUrlGroup)(void *)GetProcAddress(h, "HttpCloseUrlGroup");
    }
    if ((h = LoadLibraryA("qwave.dll")) != NULL) {
        g_api.QOSCreateHandle = (pfn_QOSCreateHandle)(void *)GetProcAddress(h, "QOSCreateHandle");
        g_api.QOSCloseHandle  = (pfn_QOSCloseHandle)(void *)GetProcAddress(h, "QOSCloseHandle");
    }
    if ((h = LoadLibraryA("rasapi32.dll")) != NULL) {
        g_api.RasEnumEntriesW     = (pfn_RasEnumEntriesW)(void *)GetProcAddress(h, "RasEnumEntriesW");
        g_api.RasEnumConnectionsW = (pfn_RasEnumConnectionsW)(void *)GetProcAddress(h, "RasEnumConnectionsW");
    }
    if ((h = LoadLibraryA("esent.dll")) != NULL) {
        g_api.JetCreateInstanceW = (pfn_JetCreateInstanceW)(void *)GetProcAddress(h, "JetCreateInstanceW");
        g_api.JetTerm            = (pfn_JetTerm)(void *)GetProcAddress(h, "JetTerm");
    }
    if ((h = LoadLibraryA("rstrtmgr.dll")) != NULL) {
        g_api.RmStartSession      = (pfn_RmStartSession)(void *)GetProcAddress(h, "RmStartSession");
        g_api.RmRegisterResources = (pfn_RmRegisterResources)(void *)GetProcAddress(h, "RmRegisterResources");
        g_api.RmGetList           = (pfn_RmGetList)(void *)GetProcAddress(h, "RmGetList");
        g_api.RmEndSession        = (pfn_RmEndSession)(void *)GetProcAddress(h, "RmEndSession");
    }
    if ((h = LoadLibraryA("cabinet.dll")) != NULL) {
        g_api.FDICreate  = (pfn_FDICreate)(void *)GetProcAddress(h, "FDICreate");
        g_api.FDIDestroy = (pfn_FDIDestroy)(void *)GetProcAddress(h, "FDIDestroy");
        g_api.FCICreate  = (pfn_FCICreate)(void *)GetProcAddress(h, "FCICreate");
        g_api.FCIDestroy = (pfn_FCIDestroy)(void *)GetProcAddress(h, "FCIDestroy");
    }
    if ((h = LoadLibraryA("webauthn.dll")) != NULL) {
        g_api.WebAuthNGetApiVersionNumber = (pfn_WebAuthNGetApiVersionNumber)(void *)GetProcAddress(h, "WebAuthNGetApiVersionNumber");
        g_api.WebAuthNIsUvpa              = (pfn_WebAuthNIsUvpa)(void *)GetProcAddress(h, "WebAuthNIsUvpa");
        if (!g_api.WebAuthNIsUvpa)
            g_api.WebAuthNIsUvpa = (pfn_WebAuthNIsUvpa)(void *)GetProcAddress(h, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    }
    h = LoadLibraryA("BluetoothAPIs.dll");
    if (!h) h = LoadLibraryA("bthprops.cpl");
    if (h) {
        g_api.BluetoothFindFirstRadio = (pfn_BluetoothFindFirstRadio)(void *)GetProcAddress(h, "BluetoothFindFirstRadio");
        g_api.BluetoothFindRadioClose = (pfn_BluetoothFindRadioClose)(void *)GetProcAddress(h, "BluetoothFindRadioClose");
    }
}

/* ================================================================== Pool 0: Graphics / 3D / GPU Compute */

static const char kHlslValidVS[] =
    "cbuffer CB : register(b0) { float4 scale; };\n"
    "float4 main(float3 pos : POSITION) : SV_POSITION { return float4(pos, 1.0) * scale; }\n";
static const char kHlslValidPS[] =
    "float4 main(float4 p : SV_POSITION) : SV_Target { return float4(0.25, 0.5, 0.75, 1.0); }\n";
static const char kHlslBad[] =
    "float4 main( : INVALID { return ???; }\n";

static void run_pool_gfx_seed(uint64_t seed, int fixed_steps)
{
    Rng r;
    rng_seed(&r, 0, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(14 + rng_u32(&r, 15));

    /* Pool state */
    ID3DBlob *blobs[4] = {0};
    ID3DBlob *valid_vs_blob = NULL;
    IDXGIFactory1 *dxgi_fac[2] = {0};
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    ID3D11Buffer *d3d_bufs[3] = {0};
    ID3D11Texture2D *d3d_texs[3] = {0};
    ID3D11VertexShader *d3d_vs = NULL;
    IDirectDraw7 *dd = NULL;
    IDirectDrawSurface7 *dd_surfs[2] = {0};
    IDCompDeviceC *dcomp_dev = NULL;
    IDCompVisualC *dcomp_vis[3] = {0};
    UINT kmt_adapters[4] = {0};
    IDXCoreAdapterFactoryC *dxcore_fac = NULL;
    IUnknown *real_d3d12 = NULL;
    MockD3D12Dev_ mock_d3d12 = { g_mock_d3d12_vtbl, 1 };
    IDMLDeviceC *dml_dev = NULL;
    IUnknown *dml_op = NULL;
    IUnknown *dml_comp = NULL;

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&r, 20);
        switch (op) {
        case 0: { /* D3DCompile valid VS / PS / malformed */
            if (!g_api.D3DCompile) { diff_emit("gfx", seed, step, "d3dcompile", 0, 0, "nodll"); break; }
            int mode = (int)rng_u32(&r, 3);
            int slot = (int)rng_u32(&r, 4);
            const char *src = (mode == 0) ? kHlslValidVS : (mode == 1 ? kHlslValidPS : kHlslBad);
            const char *tgt = (mode == 1) ? "ps_4_0" : "vs_4_0";
            ID3DBlob *code = NULL, *err = NULL;
            HRESULT hr = g_api.D3DCompile(src, strlen(src), "p7f4.hlsl", NULL, NULL, "main", tgt, 0, 0, &code, &err);
            if (err) ID3D10Blob_Release(err);
            if (SUCCEEDED(hr) && code) {
                if (blobs[slot]) ID3D10Blob_Release(blobs[slot]);
                blobs[slot] = code;
                if (mode == 0 && !valid_vs_blob) { ID3D10Blob_AddRef(code); valid_vs_blob = code; }
            } else if (code) {
                ID3D10Blob_Release(code);
            }
            diff_emit("gfx", seed, step, "d3dcompile", (uint32_t)hr, 0,
                      mode == 2 ? (FAILED(hr) ? "bad_rej" : "bad_ok") : (SUCCEEDED(hr) ? "ok" : "fail"));
            break;
        }
        case 1: { /* D3DReflect / D3DStripShader / D3DDisassemble */
            int slot = (int)rng_u32(&r, 4);
            ID3DBlob *b = blobs[slot] ? blobs[slot] : valid_vs_blob;
            uint32_t sub = rng_u32(&r, 3);
            if (!b) {
                diff_emit("gfx", seed, step, "d3dcomp_ops", 0, 0, "noblob");
                break;
            }
            const void *ptr = ID3D10Blob_GetBufferPointer(b);
            SIZE_T sz = ID3D10Blob_GetBufferSize(b);
            if (sub == 0 && g_api.D3DReflect) {
                IUnknown *refl = NULL;
                HRESULT hr = g_api.D3DReflect(ptr, sz, &kIID_ID3D11ShaderReflection_, (void **)&refl);
                if (refl) IUnknown_Release(refl);
                diff_emit("gfx", seed, step, "d3dreflect", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            } else if (sub == 1 && g_api.D3DStripShader) {
                ID3DBlob *stripped = NULL;
                HRESULT hr = g_api.D3DStripShader(ptr, sz, D3DCOMPILER_STRIP_DEBUG_INFO | D3DCOMPILER_STRIP_REFLECTION_DATA, &stripped);
                if (stripped) ID3D10Blob_Release(stripped);
                diff_emit("gfx", seed, step, "d3dstrip", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            } else if (g_api.D3DDisassemble) {
                ID3DBlob *asm_b = NULL;
                HRESULT hr = g_api.D3DDisassemble(ptr, sz, 0, NULL, &asm_b);
                if (asm_b) ID3D10Blob_Release(asm_b);
                diff_emit("gfx", seed, step, "d3ddisasm", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            } else {
                diff_emit("gfx", seed, step, "d3dcomp_ops", 0, 0, "noapi");
            }
            break;
        }
        case 2: { /* D3DCreateBlob */
            if (!g_api.D3DCreateBlob) { diff_emit("gfx", seed, step, "d3dblob", 0, 0, "nodll"); break; }
            SIZE_T sz = (SIZE_T)(16 + rng_u32(&r, 512));
            ID3DBlob *b = NULL;
            HRESULT hr = g_api.D3DCreateBlob(sz, &b);
            int ok = 0;
            if (SUCCEEDED(hr) && b) {
                ok = (ID3D10Blob_GetBufferSize(b) == sz && ID3D10Blob_GetBufferPointer(b) != NULL);
                CHECK(ok, "D3DCreateBlob size/ptr mismatch");
                ID3D10Blob_Release(b);
            }
            diff_emit("gfx", seed, step, "d3dblob", (uint32_t)hr, 0, ok ? "ok" : "fail");
            break;
        }
        case 3: { /* DXGI CreateDXGIFactory1 / 2 + EnumAdapters1 + EnumOutputs + GetDesc1 */
            int use2 = (int)rng_u32(&r, 2);
            int slot = (int)rng_u32(&r, 2);
            HRESULT hr = E_NOTIMPL;
            if (use2 && g_api.CreateDXGIFactory2) {
                IDXGIFactory2 *f2 = NULL;
                hr = g_api.CreateDXGIFactory2(0, &kIID_IDXGIFactory2_, (void **)&f2);
                if (SUCCEEDED(hr) && f2) {
                    if (dxgi_fac[slot]) IDXGIFactory1_Release(dxgi_fac[slot]);
                    dxgi_fac[slot] = (IDXGIFactory1 *)f2;
                }
            } else if (g_api.CreateDXGIFactory1) {
                IDXGIFactory1 *f1 = NULL;
                hr = g_api.CreateDXGIFactory1(&kIID_IDXGIFactory1_, (void **)&f1);
                if (SUCCEEDED(hr) && f1) {
                    if (dxgi_fac[slot]) IDXGIFactory1_Release(dxgi_fac[slot]);
                    dxgi_fac[slot] = f1;
                }
            }
            int nadap = 0, nout = 0;
            if (dxgi_fac[slot]) {
                IDXGIAdapter1 *ad = NULL;
                for (UINT i = 0; i < 4 && SUCCEEDED(IDXGIFactory1_EnumAdapters1(dxgi_fac[slot], i, &ad)); i++) {
                    nadap++;
                    DXGI_ADAPTER_DESC1 desc;
                    memset(&desc, 0, sizeof(desc));
                    IDXGIAdapter1_GetDesc1(ad, &desc);
                    IDXGIOutput *out = NULL;
                    if (SUCCEEDED(IDXGIAdapter1_EnumOutputs(ad, 0, &out)) && out) {
                        nout++;
                        IDXGIOutput_Release(out);
                    }
                    IDXGIAdapter1_Release(ad);
                    ad = NULL;
                }
            }
            diff_emit("gfx", seed, step, use2 ? "dxgi_fac2" : "dxgi_fac1", (uint32_t)hr, 0,
                      nadap > 0 ? (nout > 0 ? "adap_out" : "adap") : "none");
            break;
        }
        case 4: { /* D3D11CreateDevice WARP -> REF -> HW fallback */
            if (!d3d_dev) {
                static const D3D_DRIVER_TYPE drv_order[3] = {
                    D3D_DRIVER_TYPE_WARP, D3D_DRIVER_TYPE_REFERENCE, D3D_DRIVER_TYPE_HARDWARE
                };
                HRESULT hr = E_FAIL;
                D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
                if (g_api.D3D11CreateDevice) {
                    for (int d = 0; d < 3 && !d3d_dev; d++) {
                        hr = g_api.D3D11CreateDevice(NULL, drv_order[d], NULL, 0, NULL, 0,
                                                     D3D11_SDK_VERSION, &d3d_dev, &fl, &d3d_ctx);
                    }
                }
                diff_emit("gfx", seed, step, "d3d11_dev", (uint32_t)hr, 0, d3d_dev ? "live" : "nodev");
            } else {
                diff_emit("gfx", seed, step, "d3d11_dev", 0, 0, "cached");
            }
            break;
        }
        case 5: { /* D3D11 CreateBuffer + Map/Unmap + CopyResource */
            if (!d3d_dev || !d3d_ctx) { diff_emit("gfx", seed, step, "d3d11_buf", 0, 0, "nodev"); break; }
            int slot = (int)rng_u32(&r, 3);
            D3D11_BUFFER_DESC bd;
            memset(&bd, 0, sizeof(bd));
            bd.ByteWidth = 64u * (1u + rng_u32(&r, 4));
            bd.Usage = (slot == 0) ? D3D11_USAGE_DYNAMIC : ((slot == 1) ? D3D11_USAGE_STAGING : D3D11_USAGE_DEFAULT);
            bd.BindFlags = (slot == 1) ? 0 : D3D11_BIND_VERTEX_BUFFER;
            bd.CPUAccessFlags = (slot == 0) ? D3D11_CPU_ACCESS_WRITE : ((slot == 1) ? (D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE) : 0);
            ID3D11Buffer *buf = NULL;
            HRESULT hr = ID3D11Device_CreateBuffer(d3d_dev, &bd, NULL, &buf);
            if (SUCCEEDED(hr) && buf) {
                if (d3d_bufs[slot]) ID3D11Buffer_Release(d3d_bufs[slot]);
                d3d_bufs[slot] = buf;
                if (bd.CPUAccessFlags & D3D11_CPU_ACCESS_WRITE) {
                    D3D11_MAPPED_SUBRESOURCE ms;
                    memset(&ms, 0, sizeof(ms));
                    D3D11_MAP mtype = (slot == 0) ? D3D11_MAP_WRITE_DISCARD : D3D11_MAP_WRITE;
                    if (SUCCEEDED(ID3D11DeviceContext_Map(d3d_ctx, (ID3D11Resource *)buf, 0, mtype, 0, &ms)) && ms.pData) {
                        memset(ms.pData, (int)(step & 0xFF), bd.ByteWidth);
                        ID3D11DeviceContext_Unmap(d3d_ctx, (ID3D11Resource *)buf, 0);
                    }
                }
            }
            diff_emit("gfx", seed, step, "d3d11_buf", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            break;
        }
        case 6: { /* D3D11 CreateTexture2D + CopyResource + CreateVertexShader */
            if (!d3d_dev || !d3d_ctx) { diff_emit("gfx", seed, step, "d3d11_tex", 0, 0, "nodev"); break; }
            int slot = (int)rng_u32(&r, 3);
            D3D11_TEXTURE2D_DESC td;
            memset(&td, 0, sizeof(td));
            td.Width = 16; td.Height = 16; td.MipLevels = 1; td.ArraySize = 1;
            td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
            td.SampleDesc.Count = 1;
            td.Usage = (slot == 2) ? D3D11_USAGE_STAGING : D3D11_USAGE_DEFAULT;
            td.BindFlags = (slot == 2) ? 0 : D3D11_BIND_SHADER_RESOURCE;
            td.CPUAccessFlags = (slot == 2) ? D3D11_CPU_ACCESS_READ : 0;
            ID3D11Texture2D *tex = NULL;
            HRESULT hr = ID3D11Device_CreateTexture2D(d3d_dev, &td, NULL, &tex);
            if (SUCCEEDED(hr) && tex) {
                if (d3d_texs[slot]) ID3D11Texture2D_Release(d3d_texs[slot]);
                d3d_texs[slot] = tex;
                if (d3d_texs[0] && d3d_texs[2]) {
                    ID3D11DeviceContext_CopyResource(d3d_ctx, (ID3D11Resource *)d3d_texs[2], (ID3D11Resource *)d3d_texs[0]);
                }
            }
            if (valid_vs_blob && !d3d_vs) {
                ID3D11Device_CreateVertexShader(d3d_dev, ID3D10Blob_GetBufferPointer(valid_vs_blob),
                                                ID3D10Blob_GetBufferSize(valid_vs_blob), NULL, &d3d_vs);
            }
            diff_emit("gfx", seed, step, "d3d11_tex", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            break;
        }
        case 7: { /* D3D11 Release churn */
            int which = (int)rng_u32(&r, 4);
            if (which == 0 && d3d_vs) { ID3D11VertexShader_Release(d3d_vs); d3d_vs = NULL; }
            else if (which == 1) { int s = (int)rng_u32(&r, 3); if (d3d_bufs[s]) { ID3D11Buffer_Release(d3d_bufs[s]); d3d_bufs[s] = NULL; } }
            else if (which == 2) { int s = (int)rng_u32(&r, 3); if (d3d_texs[s]) { ID3D11Texture2D_Release(d3d_texs[s]); d3d_texs[s] = NULL; } }
            diff_emit("gfx", seed, step, "d3d11_rel", 0, 0, "ok");
            break;
        }
        case 8: { /* DirectDraw: DirectDrawCreateEx + SetCooperativeLevel + CreateSurface */
            if (!g_api.DirectDrawCreateEx) { diff_emit("gfx", seed, step, "ddraw_new", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!dd) {
                hr = g_api.DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
                if (SUCCEEDED(hr) && dd) {
                    HWND hw = ensure_helper_hwnd();
                    IDirectDraw7_SetCooperativeLevel(dd, hw, DDSCL_NORMAL);
                }
            }
            if (dd) {
                int s = (int)rng_u32(&r, 2);
                DDSURFACEDESC2 ddsd;
                memset(&ddsd, 0, sizeof(ddsd));
                ddsd.dwSize = sizeof(ddsd);
                ddsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
                ddsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
                ddsd.dwWidth = 32; ddsd.dwHeight = 32;
                ddsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
                ddsd.ddpfPixelFormat.dwFlags = DDPF_RGB;
                ddsd.ddpfPixelFormat.dwRGBBitCount = 32;
                ddsd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
                ddsd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
                ddsd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
                IDirectDrawSurface7 *surf = NULL;
                hr = IDirectDraw7_CreateSurface(dd, &ddsd, &surf, NULL);
                if (SUCCEEDED(hr) && surf) {
                    if (dd_surfs[s]) IDirectDrawSurface7_Release(dd_surfs[s]);
                    dd_surfs[s] = surf;
                }
            }
            diff_emit("gfx", seed, step, "ddraw_surf", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            break;
        }
        case 9: { /* DirectDraw: Lock/Unlock + Blt */
            if (!dd_surfs[0]) { diff_emit("gfx", seed, step, "ddraw_blt", 0, 0, "nosurf"); break; }
            DDSURFACEDESC2 lk;
            memset(&lk, 0, sizeof(lk));
            lk.dwSize = sizeof(lk);
            HRESULT hr = IDirectDrawSurface7_Lock(dd_surfs[0], NULL, &lk, DDLOCK_WAIT | DDLOCK_WRITEONLY, NULL);
            if (SUCCEEDED(hr)) {
                if (lk.lpSurface) memset(lk.lpSurface, (int)(step & 0x7F), 32 * 4);
                IDirectDrawSurface7_Unlock(dd_surfs[0], NULL);
            }
            DDBLTFX fx;
            memset(&fx, 0, sizeof(fx));
            fx.dwSize = sizeof(fx);
            fx.dwFillColor = 0x00224466u;
            HRESULT bhr = dd_surfs[1]
                ? IDirectDrawSurface7_Blt(dd_surfs[1], NULL, dd_surfs[0], NULL, DDBLT_WAIT, NULL)
                : IDirectDrawSurface7_Blt(dd_surfs[0], NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx);
            diff_emit("gfx", seed, step, "ddraw_blt", (uint32_t)bhr, 0, SUCCEEDED(bhr) ? "ok" : "fail");
            break;
        }
        case 10: { /* DirectComposition: CreateDevice / CreateVisual / SetOffsetX,Y / Commit */
            if (!g_api.DCompositionCreateDevice) { diff_emit("gfx", seed, step, "dcomp", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!dcomp_dev) {
                hr = g_api.DCompositionCreateDevice(NULL, &kIID_IDCompositionDevice_, (void **)&dcomp_dev);
            }
            if (dcomp_dev) {
                int s = (int)rng_u32(&r, 3);
                if (!dcomp_vis[s]) {
                    hr = dcomp_dev->v->CreateVisual(dcomp_dev, &dcomp_vis[s]);
                }
                if (dcomp_vis[s]) {
                    float ox = (float)(rng_u32(&r, 200));
                    float oy = (float)(rng_u32(&r, 200));
                    dcomp_vis[s]->v->SetOffsetX(dcomp_vis[s], ox);
                    dcomp_vis[s]->v->SetOffsetY(dcomp_vis[s], oy);
                }
                hr = dcomp_dev->v->Commit(dcomp_dev);
            }
            diff_emit("gfx", seed, step, "dcomp", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "fail");
            break;
        }
        case 11: { /* DirectComposition visual release */
            int s = (int)rng_u32(&r, 3);
            if (dcomp_vis[s]) { dcomp_vis[s]->v->Release(dcomp_vis[s]); dcomp_vis[s] = NULL; }
            diff_emit("gfx", seed, step, "dcomp_rel", 0, 0, "ok");
            break;
        }
        case 12: { /* OpenGL: wglCreateContext + wglMakeCurrent + glGetString + wglDeleteContext */
            HWND hw = ensure_helper_hwnd();
            HDC hdc = hw ? GetDC(hw) : NULL;
            int gl_ok = 0;
            if (hdc) {
                PIXELFORMATDESCRIPTOR pfd;
                memset(&pfd, 0, sizeof(pfd));
                pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
                pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
                pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 24; pfd.cDepthBits = 16;
                int pf = ChoosePixelFormat(hdc, &pfd);
                if (pf > 0) SetPixelFormat(hdc, pf, &pfd);
                HGLRC rc = wglCreateContext(hdc);
                if (rc) {
                    if (wglMakeCurrent(hdc, rc)) {
                        const GLubyte *ver = glGetString(GL_VERSION);
                        const GLubyte *ven = glGetString(GL_VENDOR);
                        gl_ok = (ver != NULL && ven != NULL) ? 1 : 0;
                        wglMakeCurrent(NULL, NULL);
                    }
                    wglDeleteContext(rc);
                }
                ReleaseDC(hw, hdc);
            }
            diff_emit("gfx", seed, step, "wgl_ctx", (uint32_t)gl_ok, 0, gl_ok ? "ok" : "noctx");
            break;
        }
        case 13: { /* D3DKMTEnumAdapters2 + D3DKMTQueryAdapterInfo + D3DKMTCloseAdapter */
            if (!g_api.D3DKMTEnumAdapters2 || !g_api.D3DKMTCloseAdapter) {
                diff_emit("gfx", seed, step, "d3dkmt", 0, 0, "noapi");
                break;
            }
            KMT_ADAPTERINFO_ infos[4];
            memset(infos, 0, sizeof(infos));
            KMT_ENUMADAPTERS2_ ea;
            ea.NumAdapters = 4;
            ea.pAdapters = infos;
            LONG st = g_api.D3DKMTEnumAdapters2(&ea);
            if (st == 0 && ea.NumAdapters > 0) {
                for (ULONG i = 0; i < ea.NumAdapters && i < 4; i++) {
                    if (g_api.D3DKMTQueryAdapterInfo) {
                        UINT buf[16];
                        memset(buf, 0, sizeof(buf));
                        KMT_QUERYADAPTERINFO_ qi;
                        qi.hAdapter = infos[i].hAdapter;
                        qi.Type = (rng_u32(&r, 2) == 0) ? 15u /* KMTQAITYPE_UMDRIVERNAME/DRIVERVERSION */ : 13u;
                        qi.pPrivateDriverData = buf;
                        qi.PrivateDriverDataSize = sizeof(buf);
                        g_api.D3DKMTQueryAdapterInfo(&qi);
                    }
                    if (i == 0 && kmt_adapters[0] == 0) {
                        kmt_adapters[0] = infos[0].hAdapter;
                    } else {
                        KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
                        g_api.D3DKMTCloseAdapter(&ca);
                    }
                }
            }
            diff_emit("gfx", seed, step, "d3dkmt_enum", (uint32_t)st, 0, st == 0 ? "ok" : "err");
            break;
        }
        case 14: { /* Close cached KMT adapter */
            if (kmt_adapters[0] && g_api.D3DKMTCloseAdapter) {
                KMT_CLOSEADAPTER_ ca = { kmt_adapters[0] };
                LONG st = g_api.D3DKMTCloseAdapter(&ca);
                kmt_adapters[0] = 0;
                diff_emit("gfx", seed, step, "d3dkmt_close", (uint32_t)st, 0, st == 0 ? "ok" : "err");
            } else {
                diff_emit("gfx", seed, step, "d3dkmt_close", 0, 0, "empty");
            }
            break;
        }
        case 15: { /* DXCoreCreateAdapterFactory */
            if (!g_api.DXCoreCreateAdapterFactory) { diff_emit("gfx", seed, step, "dxcore", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!dxcore_fac) {
                hr = g_api.DXCoreCreateAdapterFactory(&kIID_IDXCoreAdapterFactory_, (void **)&dxcore_fac);
            }
            int has_list = 0;
            if (dxcore_fac) {
                IDXCoreAdapterListC *list = NULL;
                hr = dxcore_fac->v->CreateAdapterList(dxcore_fac, 1, &kDXCORE_ADAPTER_ATTR_D3D11_,
                                                      &kIID_IDXCoreAdapterList_, (void **)&list);
                if (SUCCEEDED(hr) && list) {
                    (void)list->v->GetAdapterCount(list);
                    has_list = 1;
                    list->v->Release(list);
                }
            }
            diff_emit("gfx", seed, step, "dxcore", (uint32_t)hr, 0, has_list ? "list" : "nolist");
            break;
        }
        case 16: { /* DirectML: DMLCreateDevice + CreateOperator + CompileOperator + Release */
            if (!g_api.DMLCreateDevice) { diff_emit("gfx", seed, step, "dml", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!dml_dev) {
                void *dev_arg = NULL;
                if (!real_d3d12 && g_api.D3D12CreateDevice) {
                    g_api.D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &kIID_ID3D12Device_, (void **)&real_d3d12);
                }
                if (real_d3d12) dev_arg = real_d3d12;
                else if (g_is_wine_or_titania) dev_arg = &mock_d3d12;
                hr = g_api.DMLCreateDevice(dev_arg, 0, &kIID_IDMLDevice_, (void **)&dml_dev);
            }
            if (dml_dev) {
                uint32_t sizes[4] = { 1, 1, 1, 4 };
                DML_BUF_TENSOR_DESC_ btd;
                memset(&btd, 0, sizeof(btd));
                btd.DataType = 1; /* FLOAT32 */
                btd.DimensionCount = 4;
                btd.Sizes = sizes;
                btd.TotalTensorSizeInBytes = 16;
                DML_TENSOR_DESC_ td = { 1 /* BUFFER */, &btd };
                DML_ID_DESC_ idd = { &td, &td, NULL };
                DML_OP_DESC_ od = { 1 /* IDENTITY */, &idd };
                if (dml_comp) { IUnknown_Release(dml_comp); dml_comp = NULL; }
                if (dml_op)   { IUnknown_Release(dml_op); dml_op = NULL; }
                hr = dml_dev->v->CreateOperator(dml_dev, &od, &kIID_IDMLOperator_, (void **)&dml_op);
                if (SUCCEEDED(hr) && dml_op) {
                    hr = dml_dev->v->CompileOperator(dml_dev, dml_op, 0, &kIID_IDMLCompiledOperator_, (void **)&dml_comp);
                }
            }
            diff_emit("gfx", seed, step, "dml_op", (uint32_t)hr, 0, dml_comp ? "compiled" : (dml_dev ? "dev" : "nodev"));
            break;
        }
        case 17: { /* OpenCL: clGetPlatformIDs */
            if (!g_api.clGetPlatformIDs) { diff_emit("gfx", seed, step, "opencl", 0, 0, "nodll"); break; }
            uint32_t nplat = 0;
            int32_t cl_rc;
            if (rng_u32(&r, 3) == 0) {
                cl_rc = g_api.clGetPlatformIDs(0, NULL, NULL); /* CL_INVALID_VALUE (-30) */
            } else {
                cl_rc = g_api.clGetPlatformIDs(0, NULL, &nplat);
                if (cl_rc == 0 && nplat > 0) {
                    void *plats[4] = {0};
                    uint32_t got = 0;
                    g_api.clGetPlatformIDs(4, plats, &got);
                }
            }
            diff_emit("gfx", seed, step, "opencl", (uint32_t)cl_rc, 0, cl_rc == 0 ? "ok" : "err");
            break;
        }
        case 18: { /* AMD AGS / NVAPI safe version & query probe */
            uint32_t flags = 0;
            if (g_api.agsGetVersionNumber) {
                int v = g_api.agsGetVersionNumber();
                if (v > 0) flags |= 1;
                if (g_api.agsCheckDriverVersion) g_api.agsCheckDriverVersion("23.1.1", 0x00170001u);
            }
            if (g_api.nvapi_QueryInterface) {
                void *pBogus = g_api.nvapi_QueryInterface(0xDEADBEEFu);
                CHECK(pBogus == NULL, "nvapi_QueryInterface(0xDEADBEEF) must return NULL");
                pfn_nvapi_void pInit = (pfn_nvapi_void)g_api.nvapi_QueryInterface(0x0150E828u);
                if (pInit) flags |= 2;
            }
            diff_emit("gfx", seed, step, "vendor_probe", flags, 0, flags ? "present" : "absent");
            break;
        }
        default: { /* Release a random shader blob or DXGI factory */
            int s = (int)rng_u32(&r, 4);
            if (blobs[s]) { ID3D10Blob_Release(blobs[s]); blobs[s] = NULL; }
            diff_emit("gfx", seed, step, "gfx_gc", 0, 0, "ok");
            break;
        }
        }
    }

    /* Full cleanup per seed */
    if (dml_comp) IUnknown_Release(dml_comp);
    if (dml_op)   IUnknown_Release(dml_op);
    if (dml_dev)  dml_dev->v->Release(dml_dev);
    if (real_d3d12) IUnknown_Release(real_d3d12);
    if (dxcore_fac) dxcore_fac->v->Release(dxcore_fac);
    for (int i = 0; i < 4; i++) {
        if (kmt_adapters[i] && g_api.D3DKMTCloseAdapter) {
            KMT_CLOSEADAPTER_ ca = { kmt_adapters[i] };
            g_api.D3DKMTCloseAdapter(&ca);
        }
    }
    for (int i = 0; i < 3; i++) if (dcomp_vis[i]) dcomp_vis[i]->v->Release(dcomp_vis[i]);
    if (dcomp_dev) dcomp_dev->v->Release(dcomp_dev);
    for (int i = 0; i < 2; i++) if (dd_surfs[i]) IDirectDrawSurface7_Release(dd_surfs[i]);
    if (dd) IDirectDraw7_Release(dd);
    if (d3d_vs) ID3D11VertexShader_Release(d3d_vs);
    for (int i = 0; i < 3; i++) if (d3d_texs[i]) ID3D11Texture2D_Release(d3d_texs[i]);
    for (int i = 0; i < 3; i++) if (d3d_bufs[i]) ID3D11Buffer_Release(d3d_bufs[i]);
    if (d3d_ctx) ID3D11DeviceContext_Release(d3d_ctx);
    if (d3d_dev) ID3D11Device_Release(d3d_dev);
    for (int i = 0; i < 2; i++) if (dxgi_fac[i]) IDXGIFactory1_Release(dxgi_fac[i]);
    if (valid_vs_blob) ID3D10Blob_Release(valid_vs_blob);
    for (int i = 0; i < 4; i++) if (blobs[i]) ID3D10Blob_Release(blobs[i]);
}

/* ================================================================== Pool 1: Legacy Audio, MIDI & Multimedia */

static void run_pool_audio_seed(uint64_t seed, int fixed_steps)
{
    Rng r;
    rng_seed(&r, 1, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(14 + rng_u32(&r, 15));

    HWAVEOUT hwo = NULL;
    WAVEHDR whdr;
    memset(&whdr, 0, sizeof(whdr));
    static int16_t kSilencePcm[64] = {0};
    int whdr_prepared = 0;

    HMIDIOUT hmo = NULL;
    HMIDIIN  hmi = NULL;
    UINT active_period = 0;

    IDirectSound8 *ds8 = NULL;
    IDirectSoundBuffer *dsbuf = NULL;

    IXAudio2 *xa2 = NULL;
    IXAudio2MasteringVoice *xa_master = NULL;
    IXAudio2SourceVoice *xa_src = NULL;

    HACMSTREAM hacm = NULL;
    IUnknown *dmusic_objs[3] = {0};

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&r, 18);
        switch (op) {
        case 0: { /* waveOutGetNumDevs + waveOutGetDevCapsW */
            UINT ndev = waveOutGetNumDevs();
            WAVEOUTCAPSW caps;
            memset(&caps, 0, sizeof(caps));
            MMRESULT mr = waveOutGetDevCapsW(ndev ? 0 : WAVE_MAPPER, &caps, sizeof(caps));
            diff_emit("audio", seed, step, "wave_caps", (uint32_t)mr, 0, ndev ? "hasdev" : "nodev");
            break;
        }
        case 1: { /* waveOutOpen(WAVE_MAPPER) */
            if (!hwo) {
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM;
                wfx.nChannels = 2;
                wfx.nSamplesPerSec = 44100;
                wfx.wBitsPerSample = 16;
                wfx.nBlockAlign = 4;
                wfx.nAvgBytesPerSec = 44100 * 4;
                MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
                if (mr != MMSYSERR_NOERROR) hwo = NULL;
                diff_emit("audio", seed, step, "wave_open", (uint32_t)mr, 0, hwo ? "open" : "nodrv");
            } else {
                diff_emit("audio", seed, step, "wave_open", 0, 0, "cached");
            }
            break;
        }
        case 2: { /* waveOutPrepareHeader -> waveOutWrite -> waveOutReset -> Unprepare */
            if (!hwo) { diff_emit("audio", seed, step, "wave_io", 0, 0, "closed"); break; }
            MMRESULT mr = MMSYSERR_NOERROR;
            if (!whdr_prepared) {
                memset(&whdr, 0, sizeof(whdr));
                whdr.lpData = (LPSTR)kSilencePcm;
                whdr.dwBufferLength = sizeof(kSilencePcm);
                mr = waveOutPrepareHeader(hwo, &whdr, sizeof(whdr));
                if (mr == MMSYSERR_NOERROR) whdr_prepared = 1;
            }
            if (whdr_prepared) {
                mr = waveOutWrite(hwo, &whdr, sizeof(whdr));
                waveOutReset(hwo);
                waveOutUnprepareHeader(hwo, &whdr, sizeof(whdr));
                whdr_prepared = 0;
            }
            diff_emit("audio", seed, step, "wave_io", (uint32_t)mr, 0, mr == MMSYSERR_NOERROR ? "ok" : "err");
            break;
        }
        case 3: { /* waveOutClose */
            if (hwo) {
                waveOutReset(hwo);
                if (whdr_prepared) { waveOutUnprepareHeader(hwo, &whdr, sizeof(whdr)); whdr_prepared = 0; }
                MMRESULT mr = waveOutClose(hwo);
                hwo = NULL;
                diff_emit("audio", seed, step, "wave_close", (uint32_t)mr, 0, mr == MMSYSERR_NOERROR ? "ok" : "err");
            } else {
                diff_emit("audio", seed, step, "wave_close", 0, 0, "empty");
            }
            break;
        }
        case 4: { /* midiOutGetNumDevs / midiInGetNumDevs */
            UINT no = midiOutGetNumDevs();
            UINT ni = midiInGetNumDevs();
            diff_emit("audio", seed, step, "midi_devs", (no ? 1u : 0u) | (ni ? 2u : 0u), 0, "ok");
            break;
        }
        case 5: { /* midiOutOpen -> ShortMsg -> Reset -> Close */
            if (!hmo) {
                MMRESULT mr = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
                if (mr != MMSYSERR_NOERROR) hmo = NULL;
                if (hmo) {
                    midiOutShortMsg(hmo, 0x00403C90u);
                    midiOutShortMsg(hmo, 0x00003C80u);
                    midiOutReset(hmo);
                }
                diff_emit("audio", seed, step, "midi_out", (uint32_t)mr, 0, hmo ? "open" : "nodrv");
            } else {
                midiOutReset(hmo);
                MMRESULT mr = midiOutClose(hmo);
                hmo = NULL;
                diff_emit("audio", seed, step, "midi_out_cls", (uint32_t)mr, 0, "ok");
            }
            break;
        }
        case 6: { /* midiInOpen -> Start -> Stop -> Reset -> Close */
            if (!hmi) {
                MMRESULT mr = midiInOpen(&hmi, 0, 0, 0, CALLBACK_NULL);
                if (mr != MMSYSERR_NOERROR) hmi = NULL;
                if (hmi) {
                    midiInStart(hmi);
                    midiInStop(hmi);
                    midiInReset(hmi);
                }
                diff_emit("audio", seed, step, "midi_in", (uint32_t)mr, 0, hmi ? "open" : "nodrv");
            } else {
                midiInStop(hmi);
                midiInReset(hmi);
                MMRESULT mr = midiInClose(hmi);
                hmi = NULL;
                diff_emit("audio", seed, step, "midi_in_cls", (uint32_t)mr, 0, "ok");
            }
            break;
        }
        case 7: { /* mciSendStringW invalid / status / close */
            static const WCHAR *kMciCmds[3] = {
                L"invalid_p7f4_cmd xyz",
                L"status nonexistent_p7f4 mode",
                L"close all"
            };
            int c = (int)rng_u32(&r, 3);
            WCHAR resp[128];
            resp[0] = 0;
            MCIERROR me = mciSendStringW(kMciCmds[c], resp, 128, NULL);
            diff_emit("audio", seed, step, "mci_str", (uint32_t)me, 0, me == 0 ? "ok" : "err");
            break;
        }
        case 8: { /* timeGetTime / timeBeginPeriod / timeEndPeriod */
            DWORD t = timeGetTime();
            MMRESULT mr = TIMERR_NOERROR;
            if (!active_period) {
                UINT p = 1u + rng_u32(&r, 8);
                mr = timeBeginPeriod(p);
                if (mr == TIMERR_NOERROR) active_period = p;
            } else {
                mr = timeEndPeriod(active_period);
                active_period = 0;
            }
            diff_emit("audio", seed, step, "time_period", (uint32_t)mr, 0, t ? "tick" : "zero");
            break;
        }
        case 9: { /* DirectSoundCreate8 + SetCooperativeLevel + CreateSoundBuffer */
            if (!g_api.DirectSoundCreate8) { diff_emit("audio", seed, step, "dsound_new", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!ds8) {
                hr = g_api.DirectSoundCreate8(NULL, &ds8, NULL);
                if (SUCCEEDED(hr) && ds8) {
                    HWND hw = ensure_helper_hwnd();
                    IDirectSound8_SetCooperativeLevel(ds8, hw, DSSCL_NORMAL);
                } else {
                    ds8 = NULL;
                }
            }
            if (ds8 && !dsbuf) {
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 22050;
                wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 22050 * 4;
                DSBUFFERDESC desc;
                memset(&desc, 0, sizeof(desc));
                desc.dwSize = sizeof(desc);
                desc.dwFlags = DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2;
                desc.dwBufferBytes = 4096;
                desc.lpwfxFormat = &wfx;
                hr = IDirectSound8_CreateSoundBuffer(ds8, &desc, &dsbuf, NULL);
                if (FAILED(hr)) dsbuf = NULL;
            }
            diff_emit("audio", seed, step, "dsound_new", (uint32_t)hr, 0, dsbuf ? "buf" : (ds8 ? "dev" : "nodrv"));
            break;
        }
        case 10: { /* DirectSound Lock/Unlock + Play/Stop */
            if (!dsbuf) { diff_emit("audio", seed, step, "dsound_io", 0, 0, "nobuf"); break; }
            void *p1 = NULL, *p2 = NULL;
            DWORD n1 = 0, n2 = 0;
            HRESULT hr = IDirectSoundBuffer_Lock(dsbuf, 0, 512, &p1, &n1, &p2, &n2, 0);
            if (SUCCEEDED(hr)) {
                if (p1 && n1) memset(p1, 0, n1);
                if (p2 && n2) memset(p2, 0, n2);
                IDirectSoundBuffer_Unlock(dsbuf, p1, n1, p2, n2);
                IDirectSoundBuffer_Play(dsbuf, 0, 0, 0);
                IDirectSoundBuffer_Stop(dsbuf);
            }
            diff_emit("audio", seed, step, "dsound_io", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 11: { /* DirectSound Release churn */
            if (dsbuf) { IDirectSoundBuffer_Stop(dsbuf); IDirectSoundBuffer_Release(dsbuf); dsbuf = NULL; }
            if (ds8 && rng_u32(&r, 2) == 0) { IDirectSound8_Release(ds8); ds8 = NULL; }
            diff_emit("audio", seed, step, "dsound_rel", 0, 0, "ok");
            break;
        }
        case 12: { /* XAudio2Create + CreateMasteringVoice + CreateSourceVoice */
            if (!g_api.XAudio2Create) { diff_emit("audio", seed, step, "xa2_new", 0, 0, "nodll"); break; }
            HRESULT hr = S_OK;
            if (!xa2) {
                hr = g_api.XAudio2Create(&xa2, 0, XAUDIO2_DEFAULT_PROCESSOR);
                if (FAILED(hr)) xa2 = NULL;
            }
            if (xa2 && !xa_master) {
                hr = IXAudio2_CreateMasteringVoice(xa2, &xa_master, XAUDIO2_DEFAULT_CHANNELS,
                                                   XAUDIO2_DEFAULT_SAMPLERATE, 0, NULL, NULL, AudioCategory_GameEffects);
                if (FAILED(hr)) xa_master = NULL;
            }
            if (xa2 && xa_master && !xa_src) {
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 44100;
                wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 44100 * 4;
                hr = IXAudio2_CreateSourceVoice(xa2, &xa_src, &wfx, 0, 2.0f, NULL, NULL, NULL);
                if (FAILED(hr)) xa_src = NULL;
            }
            diff_emit("audio", seed, step, "xa2_new", (uint32_t)hr, 0, xa_src ? "src" : (xa_master ? "master" : "nodrv"));
            break;
        }
        case 13: { /* XAudio2 StartEngine / StopEngine / Release */
            if (!xa2) { diff_emit("audio", seed, step, "xa2_ctl", 0, 0, "noxa2"); break; }
            HRESULT hr = IXAudio2_StartEngine(xa2);
            IXAudio2_StopEngine(xa2);
            if (rng_u32(&r, 2) == 0) {
                if (xa_src) { IXAudio2SourceVoice_DestroyVoice(xa_src); xa_src = NULL; }
                if (xa_master) { IXAudio2MasteringVoice_DestroyVoice(xa_master); xa_master = NULL; }
                IXAudio2_Release(xa2);
                xa2 = NULL;
            }
            diff_emit("audio", seed, step, "xa2_ctl", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 14: { /* msacm32: acmGetVersion + acmMetrics + acmFormatSuggest */
            if (!g_api.acmGetVersion || !g_api.acmMetrics) { diff_emit("audio", seed, step, "msacm_q", 0, 0, "nodll"); break; }
            DWORD ver = g_api.acmGetVersion();
            DWORD maxfmt = 0;
            MMRESULT mr = g_api.acmMetrics(NULL, ACM_METRIC_MAX_SIZE_FORMAT, &maxfmt);
            if (g_api.acmFormatSuggest) {
                WAVEFORMATEX src, dst;
                memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));
                src.wFormatTag = WAVE_FORMAT_PCM; src.nChannels = 1; src.nSamplesPerSec = 22050;
                src.wBitsPerSample = 16; src.nBlockAlign = 2; src.nAvgBytesPerSec = 44100;
                dst.wFormatTag = WAVE_FORMAT_PCM;
                g_api.acmFormatSuggest(NULL, &src, &dst, sizeof(dst), ACM_FORMATSUGGESTF_WFORMATTAG);
            }
            diff_emit("audio", seed, step, "msacm_q", (uint32_t)mr, 0, ver ? "ok" : "nover");
            break;
        }
        case 15: { /* msacm32: acmStreamOpen / Close */
            if (!g_api.acmStreamOpen || !g_api.acmStreamClose) { diff_emit("audio", seed, step, "msacm_stm", 0, 0, "nodll"); break; }
            if (!hacm) {
                WAVEFORMATEX s, d;
                memset(&s, 0, sizeof(s)); memset(&d, 0, sizeof(d));
                s.wFormatTag = WAVE_FORMAT_PCM; s.nChannels = 1; s.nSamplesPerSec = 22050; s.wBitsPerSample = 16; s.nBlockAlign = 2; s.nAvgBytesPerSec = 44100;
                d.wFormatTag = WAVE_FORMAT_PCM; d.nChannels = 1; d.nSamplesPerSec = 22050; d.wBitsPerSample = 8;  d.nBlockAlign = 1; d.nAvgBytesPerSec = 22050;
                MMRESULT mr = g_api.acmStreamOpen(&hacm, NULL, &s, &d, NULL, 0, 0, ACM_STREAMOPENF_NONREALTIME);
                if (mr != 0) hacm = NULL;
                diff_emit("audio", seed, step, "msacm_open", (uint32_t)mr, 0, hacm ? "open" : "err");
            } else {
                MMRESULT mr = g_api.acmStreamClose(hacm, 0);
                hacm = NULL;
                diff_emit("audio", seed, step, "msacm_close", (uint32_t)mr, 0, mr == 0 ? "ok" : "err");
            }
            break;
        }
        case 16: { /* dmusic: CoCreateInstance(DirectMusic / Loader / Performance) + QI */
            static const GUID *kClsids[3] = { &kCLSID_DirectMusic_, &kCLSID_DirectMusicLoader_, &kCLSID_DirectMusicPerformance_ };
            static const GUID *kIids[3]   = { &kIID_IDirectMusic_,  &kIID_IDirectMusicLoader_,  &kIID_IDirectMusicPerformance_ };
            int idx = (int)rng_u32(&r, 3);
            IUnknown *obj = NULL;
            HRESULT hr = CoCreateInstance(kClsids[idx], NULL, CLSCTX_INPROC_SERVER, kIids[idx], (void **)&obj);
            if (SUCCEEDED(hr) && obj) {
                IUnknown *u = NULL, *bog = NULL;
                HRESULT q1 = IUnknown_QueryInterface(obj, &kIID_IUnknown_, (void **)&u);
                HRESULT q2 = IUnknown_QueryInterface(obj, &kIID_Bogus_, (void **)&bog);
                CHECK(q1 == S_OK && u != NULL, "DirectMusic QI(IUnknown) failed");
                CHECK(q2 == E_NOINTERFACE && bog == NULL, "DirectMusic QI(Bogus) should fail");
                if (u) IUnknown_Release(u);
                if (bog) IUnknown_Release(bog);
                if (dmusic_objs[idx]) IUnknown_Release(dmusic_objs[idx]);
                dmusic_objs[idx] = obj;
            }
            diff_emit("audio", seed, step, "dmusic_co", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "unreg");
            break;
        }
        default: { /* Release dmusic object */
            int idx = (int)rng_u32(&r, 3);
            if (dmusic_objs[idx]) { IUnknown_Release(dmusic_objs[idx]); dmusic_objs[idx] = NULL; }
            diff_emit("audio", seed, step, "dmusic_rel", 0, 0, "ok");
            break;
        }
        }
    }

    /* Cleanup */
    for (int i = 0; i < 3; i++) if (dmusic_objs[i]) IUnknown_Release(dmusic_objs[i]);
    if (hacm && g_api.acmStreamClose) g_api.acmStreamClose(hacm, 0);
    if (xa_src) IXAudio2SourceVoice_DestroyVoice(xa_src);
    if (xa_master) IXAudio2MasteringVoice_DestroyVoice(xa_master);
    if (xa2) IXAudio2_Release(xa2);
    if (dsbuf) { IDirectSoundBuffer_Stop(dsbuf); IDirectSoundBuffer_Release(dsbuf); }
    if (ds8) IDirectSound8_Release(ds8);
    if (active_period) timeEndPeriod(active_period);
    if (hmi) { midiInStop(hmi); midiInReset(hmi); midiInClose(hmi); }
    if (hmo) { midiOutReset(hmo); midiOutClose(hmo); }
    if (hwo) {
        waveOutReset(hwo);
        if (whdr_prepared) waveOutUnprepareHeader(hwo, &whdr, sizeof(whdr));
        waveOutClose(hwo);
    }
}

/* ================================================================== Pool 2: Loader, SxS, Debug, ConPTY & UI */

static const char kValidManifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "  <assemblyIdentity type=\"win32\" name=\"Titania.P7F4.Test\" version=\"1.0.0.0\"/>\r\n"
    "</assembly>\r\n";
static const char kBadManifest[] = "<assembly xmlns=\"broken\"><unclosed";

static void run_pool_sysui_seed(uint64_t seed, int fixed_steps, const WCHAR *valid_mf, const WCHAR *bad_mf)
{
    Rng r;
    rng_seed(&r, 2, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(14 + rng_u32(&r, 15));

    HMODULE mods[4] = {0};
    HANDLE actctxs[3] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    ULONG_PTR act_cookies[4] = {0};
    int act_depth = 0;

    int sym_inited = 0;
    HANDLE sym_proc = (HANDLE)(uintptr_t)(0x5100u + (seed & 0xFFu));

    HWND re_hwnd = NULL;
    SCRIPT_CACHE sc_cache[2] = { NULL, NULL };
    HIMC himcs[2] = { NULL, NULL };
    HIMC orig_himc = NULL;
    int himc_assoc = 0;

    HDC mem_dc = CreateCompatibleDC(NULL);
    HFONT old_font = mem_dc ? (HFONT)SelectObject(mem_dc, GetStockObject(DEFAULT_GUI_FONT)) : NULL;

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&r, 18);
        switch (op) {
        case 0: { /* LoadLibraryExW churn */
            static const WCHAR *kDlls[4] = { L"version.dll", L"msimg32.dll", L"lz32.dll", L"nonexistent_p7f4_xyz.dll" };
            static const DWORD kFlags[3] = { 0, LOAD_LIBRARY_AS_DATAFILE, DONT_RESOLVE_DLL_REFERENCES };
            int s = (int)rng_u32(&r, 4);
            int d = (int)rng_u32(&r, 4);
            DWORD fl = kFlags[rng_u32(&r, 3)];
            SetLastError(0);
            HMODULE hm = LoadLibraryExW(kDlls[d], NULL, fl);
            DWORD gle = hm ? 0 : GetLastError();
            if (hm) {
                if (mods[s]) FreeLibrary(mods[s]);
                mods[s] = hm;
            }
            diff_emit("sysui", seed, step, "loadlib_ex", hm ? 1u : 0u, gle, hm ? "loaded" : "miss");
            break;
        }
        case 1: { /* GetModuleHandleExW + GetProcAddress + FreeLibrary */
            int s = (int)rng_u32(&r, 4);
            HMODULE hm = NULL;
            SetLastError(0);
            DWORD fl = (rng_u32(&r, 2) == 0) ? GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT : 0;
            BOOL ok = GetModuleHandleExW(fl, L"kernel32.dll", &hm);
            DWORD gle = ok ? 0 : GetLastError();
            FARPROC fp = (ok && hm) ? GetProcAddress(hm, (rng_u32(&r, 2) == 0) ? "GetTickCount" : "NoSuchProcP7F4") : NULL;
            if (ok && hm && fl == 0) FreeLibrary(hm);
            if (mods[s] && rng_u32(&r, 2) == 0) { FreeLibrary(mods[s]); mods[s] = NULL; }
            diff_emit("sysui", seed, step, "mod_proc", ok ? (fp ? 2u : 1u) : 0u, gle, fp ? "found" : "miss");
            break;
        }
        case 2: { /* CreateActCtxW (valid + malformed + missing) */
            int s = (int)rng_u32(&r, 3);
            int mode = (int)rng_u32(&r, 3);
            ACTCTXW ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = sizeof(ac);
            ac.lpSource = (mode == 0) ? valid_mf : ((mode == 1) ? bad_mf : L"Z:\\no_such_p7f4.manifest");
            SetLastError(0);
            HANDLE h = CreateActCtxW(&ac);
            DWORD gle = (h != INVALID_HANDLE_VALUE) ? 0 : GetLastError();
            if (h != INVALID_HANDLE_VALUE) {
                if (actctxs[s] != INVALID_HANDLE_VALUE) ReleaseActCtx(actctxs[s]);
                actctxs[s] = h;
            }
            diff_emit("sysui", seed, step, "actctx_new", (h != INVALID_HANDLE_VALUE) ? 1u : 0u, gle,
                      mode == 0 ? (h != INVALID_HANDLE_VALUE ? "ok" : "fail") : "bad_rej");
            break;
        }
        case 3: { /* ActivateActCtx / DeactivateActCtx / GetCurrentActCtx / AddRefActCtx */
            uint32_t sub = rng_u32(&r, 3);
            if (sub == 0 && act_depth < 4) {
                int s = (int)rng_u32(&r, 3);
                HANDLE h = actctxs[s];
                if (h != INVALID_HANDLE_VALUE) {
                    ULONG_PTR ck = 0;
                    SetLastError(0);
                    BOOL ok = ActivateActCtx(h, &ck);
                    DWORD gle = ok ? 0 : GetLastError();
                    if (ok) act_cookies[act_depth++] = ck;
                    diff_emit("sysui", seed, step, "actctx_act", ok ? 1u : 0u, gle, ok ? "pushed" : "fail");
                } else {
                    diff_emit("sysui", seed, step, "actctx_act", 0, 0, "empty");
                }
            } else if (sub == 1 && act_depth > 0) {
                ULONG_PTR ck = act_cookies[--act_depth];
                SetLastError(0);
                BOOL ok = DeactivateActCtx(0, ck);
                diff_emit("sysui", seed, step, "actctx_deact", ok ? 1u : 0u, ok ? 0 : GetLastError(), ok ? "popped" : "fail");
            } else {
                HANDLE cur = INVALID_HANDLE_VALUE;
                BOOL ok = GetCurrentActCtx(&cur);
                if (ok && cur != NULL && cur != INVALID_HANDLE_VALUE) {
                    AddRefActCtx(cur);
                    ReleaseActCtx(cur);
                    ReleaseActCtx(cur);
                }
                diff_emit("sysui", seed, step, "actctx_cur", ok ? 1u : 0u, 0, cur ? "active" : "null");
            }
            break;
        }
        case 4: { /* dbghelp: SymInitializeW / SymSetOptions / SymLoadModuleExW / SymFromNameW */
            if (!g_api.SymInitializeW || !g_api.SymCleanup) { diff_emit("sysui", seed, step, "dbg_sym", 0, 0, "nodll"); break; }
            if (!sym_inited) {
                if (g_api.SymSetOptions) g_api.SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
                SetLastError(0);
                BOOL ok = g_api.SymInitializeW(sym_proc, NULL, FALSE);
                DWORD gle = ok ? 0 : GetLastError();
                if (ok) sym_inited = 1;
                diff_emit("sysui", seed, step, "sym_init", ok ? 1u : 0u, gle, ok ? "ok" : "fail");
            } else {
                WCHAR modp[MAX_PATH];
                GetModuleFileNameW(NULL, modp, MAX_PATH);
                DWORD64 base = 0;
                if (g_api.SymLoadModuleExW) {
                    base = g_api.SymLoadModuleExW(sym_proc, NULL, modp, L"p7f4", (DWORD64)(uintptr_t)GetModuleHandleW(NULL), 0, NULL, 0);
                }
                BOOL fnd = FALSE;
                if (g_api.SymFromNameW) {
                    struct { SYMBOL_INFOW si; WCHAR pad[64]; } buf;
                    memset(&buf, 0, sizeof(buf));
                    buf.si.SizeOfStruct = sizeof(SYMBOL_INFOW);
                    buf.si.MaxNameLen = 64;
                    fnd = g_api.SymFromNameW(sym_proc, L"p7f4!main", &buf.si);
                }
                diff_emit("sysui", seed, step, "sym_load", base ? 1u : 0u, 0, fnd ? "found" : "loaded");
            }
            break;
        }
        case 5: { /* dbghelp: SymCleanup */
            if (sym_inited && g_api.SymCleanup) {
                BOOL ok = g_api.SymCleanup(sym_proc);
                sym_inited = 0;
                diff_emit("sysui", seed, step, "sym_clean", ok ? 1u : 0u, 0, ok ? "ok" : "fail");
            } else {
                diff_emit("sysui", seed, step, "sym_clean", 0, 0, "idle");
            }
            break;
        }
        case 6: { /* ImageNtHeader + UnDecorateSymbolName */
            uint32_t res = 0;
            if (g_api.ImageNtHeader) {
                PIMAGE_NT_HEADERS nt = g_api.ImageNtHeader(GetModuleHandleW(NULL));
                if (nt && nt->Signature == IMAGE_NT_SIGNATURE) res |= 1;
                BYTE bogus[64];
                memset(bogus, 0xCC, sizeof(bogus));
                if (g_api.ImageNtHeader(bogus) == NULL) res |= 2;
            }
            if (g_api.UnDecorateSymbolName) {
                static const char *kSyms[3] = { "?foo@@YAHH@Z", "?bar@@3HA", "plain_symbol" };
                char out[128];
                memset(out, 0, sizeof(out));
                DWORD n = g_api.UnDecorateSymbolName(kSyms[rng_u32(&r, 3)], out, (DWORD)sizeof(out), UNDNAME_COMPLETE);
                if (n > 0) res |= 4;
            }
            diff_emit("sysui", seed, step, "dbg_misc", res, 0, res ? "ok" : "nodll");
            break;
        }
        case 7: { /* IsDebuggerPresent + CheckRemoteDebuggerPresent + OutputDebugStringW */
            BOOL dbg = IsDebuggerPresent();
            BOOL rem = FALSE;
            BOOL ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &rem);
            OutputDebugStringW(L"p7f4_debug_probe");
            diff_emit("sysui", seed, step, "dbg_proc", (uint32_t)((ok ? 1 : 0) | (dbg ? 2 : 0) | (rem ? 4 : 0)), 0, "ok");
            break;
        }
        case 8: { /* ConPTY: CreatePseudoConsole + ResizePseudoConsole + ClosePseudoConsole */
            if (!g_api.CreatePseudoConsole || !g_api.ClosePseudoConsole) {
                diff_emit("sysui", seed, step, "conpty", 0, 0, "noapi");
                break;
            }
            HANDLE inR = NULL, inW = NULL, outR = NULL, outW = NULL;
            HRESULT hr = E_FAIL;
            if (CreatePipe(&inR, &inW, NULL, 0) && CreatePipe(&outR, &outW, NULL, 0)) {
                HPCON_ hpc = NULL;
                COORD sz = { 80, 25 };
                hr = g_api.CreatePseudoConsole(sz, inR, outW, 0, &hpc);
                CloseHandle(inR); inR = NULL;
                CloseHandle(outW); outW = NULL;
                if (SUCCEEDED(hr) && hpc) {
                    if (g_api.ResizePseudoConsole) {
                        COORD sz2 = { (SHORT)(60 + rng_u32(&r, 60)), (SHORT)(20 + rng_u32(&r, 20)) };
                        g_api.ResizePseudoConsole(hpc, sz2);
                    }
                    /* Close reader end before ClosePseudoConsole so conhost never blocks on pipe output */
                    CloseHandle(outR); outR = NULL;
                    g_api.ClosePseudoConsole(hpc);
                }
            }
            if (inR)  CloseHandle(inR);
            if (inW)  CloseHandle(inW);
            if (outR) CloseHandle(outR);
            if (outW) CloseHandle(outW);
            diff_emit("sysui", seed, step, "conpty", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 9: { /* Console: GetConsoleMode / GetConsoleScreenBufferInfo / CreateConsoleScreenBuffer */
            HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
            DWORD mode = 0;
            BOOL m_ok = GetConsoleMode(hout, &mode);
            CONSOLE_SCREEN_BUFFER_INFO csbi;
            memset(&csbi, 0, sizeof(csbi));
            BOOL i_ok = GetConsoleScreenBufferInfo(hout, &csbi);
            HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                                  FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                  NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            int sb_ok = (sb != INVALID_HANDLE_VALUE && sb != NULL);
            if (sb_ok) CloseHandle(sb);
            diff_emit("sysui", seed, step, "console_api", (uint32_t)((m_ok ? 1 : 0) | (i_ok ? 2 : 0) | (sb_ok ? 4 : 0)), 0, "ok");
            break;
        }
        case 10: { /* RichEdit: CreateWindowW(RICHEDIT50W) + WM_SETTEXT / EM_SETSEL / EM_REPLACESEL / EM_UNDO / EM_GETTEXTRANGE */
            const WCHAR *cls = g_api.has_msftedit ? L"RICHEDIT50W" : (g_api.has_riched20 ? L"RichEdit20W" : NULL);
            if (!cls) { diff_emit("sysui", seed, step, "richedit", 0, 0, "nodll"); break; }
            if (!re_hwnd) {
                re_hwnd = CreateWindowExW(0, cls, L"", WS_POPUP | ES_MULTILINE, 0, 0, 120, 60,
                                          NULL, NULL, GetModuleHandleW(NULL), NULL);
            }
            if (re_hwnd) {
                SendMessageW(re_hwnd, WM_SETTEXT, 0, (LPARAM)L"Hello RichEdit P7F4");
                SendMessageW(re_hwnd, EM_SETSEL, 6, 14);
                SendMessageW(re_hwnd, EM_REPLACESEL, TRUE, (LPARAM)L"Titania");
                SendMessageW(re_hwnd, EM_UNDO, 0, 0);
                WCHAR tbuf[64];
                memset(tbuf, 0, sizeof(tbuf));
                TEXTRANGEW tr;
                tr.chrg.cpMin = 0; tr.chrg.cpMax = 16; tr.lpstrText = tbuf;
                LRESULT got = SendMessageW(re_hwnd, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
                diff_emit("sysui", seed, step, "richedit", (uint32_t)(got > 0 ? 1 : 0), 0, got > 0 ? "text" : "empty");
            } else {
                diff_emit("sysui", seed, step, "richedit", 0, 0, "nohwnd");
            }
            break;
        }
        case 11: { /* RichEdit DestroyWindow churn */
            if (re_hwnd) { DestroyWindow(re_hwnd); re_hwnd = NULL; }
            diff_emit("sysui", seed, step, "richedit_del", 0, 0, "ok");
            break;
        }
        case 12: { /* USP10: ScriptItemize -> ScriptShape -> ScriptPlace */
            if (!g_api.ScriptItemize || !g_api.ScriptShape || !g_api.ScriptPlace) {
                diff_emit("sysui", seed, step, "usp10", 0, 0, "nodll");
                break;
            }
            static const WCHAR *kTexts[3] = { L"Hello 123", L"Titania Win11", L"ABC \x05D0\x05D1" };
            const WCHAR *txt = kTexts[rng_u32(&r, 3)];
            int len = (int)wcslen(txt);
            int slot = (int)rng_u32(&r, 2);
            SCRIPT_ITEM items[16];
            int nitems = 0;
            HRESULT hr = g_api.ScriptItemize(txt, len, 15, NULL, NULL, items, &nitems);
            if (SUCCEEDED(hr) && nitems > 0 && mem_dc) {
                WORD glyphs[32], logclust[32];
                SCRIPT_VISATTR sva[32];
                int ng = 0;
                int run_len = items[1].iCharPos - items[0].iCharPos;
                if (run_len > 0 && run_len <= 32) {
                    hr = g_api.ScriptShape(mem_dc, &sc_cache[slot], txt + items[0].iCharPos, run_len, 32,
                                           &items[0].a, glyphs, logclust, sva, &ng);
                    if (SUCCEEDED(hr) && ng > 0) {
                        int adv[32];
                        GOFFSET goff[32];
                        ABC abc;
                        hr = g_api.ScriptPlace(mem_dc, &sc_cache[slot], glyphs, ng, sva, &items[0].a, adv, goff, &abc);
                    }
                }
            }
            diff_emit("sysui", seed, step, "usp10", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 13: { /* USP10 ScriptFreeCache */
            int slot = (int)rng_u32(&r, 2);
            HRESULT hr = (g_api.ScriptFreeCache && sc_cache[slot]) ? g_api.ScriptFreeCache(&sc_cache[slot]) : S_OK;
            diff_emit("sysui", seed, step, "usp10_free", (uint32_t)hr, 0, "ok");
            break;
        }
        case 14: { /* IMM32: ImmCreateContext / Associate / SetOpenStatus / GetCompositionStringW */
            HWND hw = ensure_helper_hwnd();
            int s = (int)rng_u32(&r, 2);
            if (!himcs[s]) himcs[s] = ImmCreateContext();
            int ok = 0;
            if (himcs[s] && hw) {
                HIMC prev = ImmAssociateContext(hw, himcs[s]);
                if (!himc_assoc) { orig_himc = prev; himc_assoc = 1; }
                ImmSetOpenStatus(himcs[s], (rng_u32(&r, 2) == 0));
                WCHAR cbuf[32];
                ImmGetCompositionStringW(himcs[s], GCS_COMPSTR, cbuf, sizeof(cbuf));
                ok = 1;
            }
            diff_emit("sysui", seed, step, "imm32", (uint32_t)ok, 0, ok ? "ok" : "fail");
            break;
        }
        case 15: { /* IMM32 restore & ImmDestroyContext */
            HWND hw = ensure_helper_hwnd();
            if (himc_assoc && hw) { ImmAssociateContext(hw, orig_himc); himc_assoc = 0; }
            for (int i = 0; i < 2; i++) {
                if (himcs[i]) { ImmDestroyContext(himcs[i]); himcs[i] = NULL; }
            }
            diff_emit("sysui", seed, step, "imm32_del", 0, 0, "ok");
            break;
        }
        case 16: { /* Clipboard: Open -> Empty -> SetData -> GetData -> Close */
            HWND hw = ensure_helper_hwnd();
            int ok = 0;
            if (OpenClipboard(hw)) {
                EmptyClipboard();
                const WCHAR *msg = L"TitaniaP7F4Clip";
                SIZE_T bytes = (wcslen(msg) + 1) * sizeof(WCHAR);
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (hg) {
                    void *p = GlobalLock(hg);
                    if (p) { memcpy(p, msg, bytes); GlobalUnlock(hg); }
                    if (!SetClipboardData(CF_UNICODETEXT, hg)) {
                        GlobalFree(hg);
                    } else {
                        HANDLE got = GetClipboardData(CF_UNICODETEXT);
                        if (got) {
                            const WCHAR *gp = (const WCHAR *)GlobalLock(got);
                            if (gp) { ok = (wcscmp(gp, msg) == 0); GlobalUnlock(got); }
                        }
                    }
                }
                CloseClipboard();
            }
            diff_emit("sysui", seed, step, "clipboard", (uint32_t)ok, 0, ok ? "match" : "busy");
            break;
        }
        default: { /* Release an ActCtx */
            int s = (int)rng_u32(&r, 3);
            if (actctxs[s] != INVALID_HANDLE_VALUE) {
                ReleaseActCtx(actctxs[s]);
                actctxs[s] = INVALID_HANDLE_VALUE;
            }
            diff_emit("sysui", seed, step, "actctx_rel", 0, 0, "ok");
            break;
        }
        }
    }

    /* Full cleanup per seed */
    if (himc_assoc && g_helper_hwnd) ImmAssociateContext(g_helper_hwnd, orig_himc);
    for (int i = 0; i < 2; i++) if (himcs[i]) ImmDestroyContext(himcs[i]);
    for (int i = 0; i < 2; i++) if (sc_cache[i] && g_api.ScriptFreeCache) g_api.ScriptFreeCache(&sc_cache[i]);
    if (mem_dc) { if (old_font) SelectObject(mem_dc, old_font); DeleteDC(mem_dc); }
    if (re_hwnd) DestroyWindow(re_hwnd);
    if (sym_inited && g_api.SymCleanup) g_api.SymCleanup(sym_proc);
    while (act_depth > 0) DeactivateActCtx(0, act_cookies[--act_depth]);
    for (int i = 0; i < 3; i++) if (actctxs[i] != INVALID_HANDLE_VALUE) ReleaseActCtx(actctxs[i]);
    for (int i = 0; i < 4; i++) if (mods[i]) FreeLibrary(mods[i]);
}

/* ================================================================== Pool 3: Scripting, Networking & Phase 6 */

static void run_pool_netp6_seed(uint64_t seed, int fixed_steps, const WCHAR *rm_target_file)
{
    Rng r;
    rng_seed(&r, 3, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (int)(14 + rng_u32(&r, 15));

    IActiveScriptC *scripts[2] = {0};
    IActiveScriptParseC *parses[2] = {0};
    IDictionaryC *dict = NULL;
    IFileSystem3C *fso = NULL;

    int http_init_cnt = 0;
    HTTP_SERVER_SESSION_ID http_sess = 0;
    HTTP_URL_GROUP_ID http_grp = 0;
    HANDLE qos_h = NULL;
    ULONG_PTR jet_inst[2] = {0};
    DWORD rm_sess = 0;
    int rm_open = 0;
    void *fdi_h = NULL;
    void *fci_h = NULL;
    int cred_live[3] = {0};
    WCHAR cred_names[3][64];
    for (int i = 0; i < 3; i++) {
        swprintf(cred_names[i], 64, L"TitaniaP7F4_Test_%lu_%d", (unsigned long)g_pid, i);
    }

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&r, 20);
        switch (op) {
        case 0: { /* IActiveScript (JScript / VBScript) create + SetScriptSite + InitNew */
            int eng = (int)rng_u32(&r, 2);
            const GUID *clsid = (eng == 0) ? &kCLSID_JScript_ : &kCLSID_VBScript_;
            if (parses[eng]) { parses[eng]->v->Release(parses[eng]); parses[eng] = NULL; }
            if (scripts[eng]) { scripts[eng]->v->Close(scripts[eng]); scripts[eng]->v->Release(scripts[eng]); scripts[eng] = NULL; }
            HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript_, (void **)&scripts[eng]);
            if (SUCCEEDED(hr) && scripts[eng]) {
                scripts[eng]->v->SetScriptSite(scripts[eng], &g_script_site);
                hr = scripts[eng]->v->QueryInterface(scripts[eng], &kIID_IActiveScriptParse_, (void **)&parses[eng]);
                if (SUCCEEDED(hr) && parses[eng]) {
                    hr = parses[eng]->v->InitNew(parses[eng]);
                }
            }
            diff_emit("netp6", seed, step, eng == 0 ? "js_new" : "vbs_new", (uint32_t)hr, 0, parses[eng] ? "ready" : "fail");
            break;
        }
        case 1: { /* IActiveScriptParse::ParseScriptText (valid eval + syntax error) + Close */
            int eng = (int)rng_u32(&r, 2);
            if (!parses[eng] && parses[1 - eng]) eng = 1 - eng;
            if (!parses[eng]) { diff_emit("netp6", seed, step, "script_eval", 0, 0, "noeng"); break; }
            int bad = (int)(rng_u32(&r, 3) == 0);
            const WCHAR *code = bad ? L"@@@ syntax error (((" : L"21 * 2";
            VARIANT res;
            VariantInit(&res);
            HRESULT hr = parses[eng]->v->ParseScriptText(parses[eng], code, NULL, NULL, NULL, 0, 0, 0x20 /* ISEXPRESSION */, &res, NULL);
            int got42 = (!bad && SUCCEEDED(hr) && ((res.vt == VT_I4 && res.lVal == 42) || (res.vt == VT_I2 && res.iVal == 42) || (res.vt == VT_R8 && res.dblVal == 42.0)));
            VariantClear(&res);
            if (rng_u32(&r, 4) == 0) {
                parses[eng]->v->Release(parses[eng]); parses[eng] = NULL;
                scripts[eng]->v->Close(scripts[eng]);
                scripts[eng]->v->Release(scripts[eng]); scripts[eng] = NULL;
            }
            diff_emit("netp6", seed, step, bad ? "script_err" : "script_eval", (uint32_t)hr, 0,
                      bad ? (FAILED(hr) ? "rej" : "ok") : (got42 ? "42" : "other"));
            break;
        }
        case 2: { /* scrrun Scripting.Dictionary Add/Exists/Item/Remove/RemoveAll */
            HRESULT hr = S_OK;
            if (!dict) {
                hr = CoCreateInstance(&kCLSID_Dictionary_, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary_, (void **)&dict);
            }
            if (dict) {
                WCHAR kbuf[16];
                swprintf(kbuf, 16, L"k%u", rng_u32(&r, 4));
                VARIANT k, v, out;
                VariantInit(&k); VariantInit(&v); VariantInit(&out);
                k.vt = VT_BSTR; k.bstrVal = SysAllocString(kbuf);
                v.vt = VT_I4; v.lVal = (LONG)(step + 1);
                uint32_t act = rng_u32(&r, 5);
                if (act == 0) {
                    hr = dict->v->Add(dict, &k, &v);
                } else if (act == 1) {
                    VARIANT_BOOL ex = VARIANT_FALSE;
                    hr = dict->v->Exists(dict, &k, &ex);
                } else if (act == 2) {
                    hr = dict->v->get_Item(dict, &k, &out);
                } else if (act == 3) {
                    hr = dict->v->Remove(dict, &k);
                } else {
                    hr = dict->v->RemoveAll(dict);
                }
                VariantClear(&k); VariantClear(&v); VariantClear(&out);
            }
            diff_emit("netp6", seed, step, "scrrun_dict", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 3: { /* scrrun Scripting.FileSystemObject temp file ops */
            HRESULT hr = S_OK;
            if (!fso) {
                hr = CoCreateInstance(&kCLSID_FileSystemObject_, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSystem3_, (void **)&fso);
            }
            if (fso) {
                WCHAR fpath[MAX_PATH];
                swprintf(fpath, MAX_PATH, L"%ls\\fso_%u.txt", g_tmp_root, rng_u32(&r, 2));
                BSTR bp = SysAllocString(fpath);
                ITextStreamC *ts = NULL;
                hr = fso->v->CreateTextFile(fso, bp, VARIANT_TRUE, VARIANT_FALSE, &ts);
                if (SUCCEEDED(hr) && ts) {
                    BSTR line = SysAllocString(L"p7f4_fso_line");
                    ts->v->WriteLine(ts, line);
                    SysFreeString(line);
                    ts->v->Close(ts);
                    ts->v->Release(ts);
                }
                VARIANT_BOOL ex = VARIANT_FALSE;
                fso->v->FileExists(fso, bp, &ex);
                fso->v->DeleteFile(fso, bp, VARIANT_TRUE);
                SysFreeString(bp);
            }
            diff_emit("netp6", seed, step, "scrrun_fso", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 4: { /* urlmon: CreateURLMonikerEx + CoInternetCombineUrl + FindMimeFromData + IsValidURL */
            if (!g_api.CreateURLMonikerEx || !g_api.CoInternetCombineUrl) {
                diff_emit("netp6", seed, step, "urlmon", 0, 0, "nodll");
                break;
            }
            uint32_t sub = rng_u32(&r, 4);
            HRESULT hr = S_OK;
            if (sub == 0) {
                IMoniker *mk = NULL;
                hr = g_api.CreateURLMonikerEx(NULL, L"https://example.invalid/a/b.html", &mk, 1 /* URL_MK_UNIFORM */);
                if (mk) IMoniker_Release(mk);
            } else if (sub == 1) {
                WCHAR comb[256];
                DWORD cch = 0;
                hr = g_api.CoInternetCombineUrl(L"https://example.invalid/dir/index.html", L"../sub/page.txt", 0, comb, 256, &cch, 0);
            } else if (sub == 2 && g_api.FindMimeFromData) {
                /* Win11 CContentAnalyzer::SampleData writes in-place to pBuffer[scan_len - 1] */
                char html[] = "<html><body>hello</body></html>";
                LPWSTR mime = NULL;
                hr = g_api.FindMimeFromData(NULL, L"test.html", html, (DWORD)strlen(html), NULL, 0, &mime, 0);
                if (mime) CoTaskMemFree(mime);
            } else if (g_api.IsValidURL) {
                hr = g_api.IsValidURL(NULL, (rng_u32(&r, 2) == 0) ? L"https://example.invalid/" : L"not a url", 0);
            }
            diff_emit("netp6", seed, step, "urlmon", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "err");
            break;
        }
        case 5: { /* httpapi: HttpInitialize / CreateServerSession / CreateUrlGroup */
            if (!g_api.HttpInitialize || !g_api.HttpCreateServerSession) {
                diff_emit("netp6", seed, step, "httpapi_new", 0, 0, "nodll");
                break;
            }
            HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
            ULONG rc = NO_ERROR;
            if (http_init_cnt == 0) {
                rc = g_api.HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL);
                if (rc == NO_ERROR) http_init_cnt++;
            }
            if (http_init_cnt > 0 && !http_sess) {
                rc = g_api.HttpCreateServerSession(v2, &http_sess, 0);
                if (rc != NO_ERROR) http_sess = 0;
            }
            if (http_sess && !http_grp && g_api.HttpCreateUrlGroup) {
                rc = g_api.HttpCreateUrlGroup(http_sess, &http_grp, 0);
                if (rc != NO_ERROR) http_grp = 0;
            }
            diff_emit("netp6", seed, step, "httpapi_new", (uint32_t)rc, 0, http_grp ? "grp" : (http_sess ? "sess" : "err"));
            break;
        }
        case 6: { /* httpapi close + terminate */
            ULONG rc = NO_ERROR;
            if (http_grp && g_api.HttpCloseUrlGroup) { rc = g_api.HttpCloseUrlGroup(http_grp); http_grp = 0; }
            if (http_sess && g_api.HttpCloseServerSession) { rc = g_api.HttpCloseServerSession(http_sess); http_sess = 0; }
            if (http_init_cnt > 0 && g_api.HttpTerminate) { g_api.HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); http_init_cnt--; }
            diff_emit("netp6", seed, step, "httpapi_cls", (uint32_t)rc, 0, "ok");
            break;
        }
        case 7: { /* qwave: QOSCreateHandle / QOSCloseHandle */
            if (!g_api.QOSCreateHandle || !g_api.QOSCloseHandle) { diff_emit("netp6", seed, step, "qwave", 0, 0, "nodll"); break; }
            if (!qos_h) {
                QOS_VERSION qv = { 1, 0 };
                SetLastError(0);
                BOOL ok = g_api.QOSCreateHandle(&qv, &qos_h);
                if (!ok) qos_h = NULL;
                diff_emit("netp6", seed, step, "qos_new", ok ? 1u : 0u, ok ? 0 : GetLastError(), ok ? "open" : "err");
            } else {
                BOOL ok = g_api.QOSCloseHandle(qos_h);
                qos_h = NULL;
                diff_emit("netp6", seed, step, "qos_cls", ok ? 1u : 0u, 0, ok ? "ok" : "err");
            }
            break;
        }
        case 8: { /* rasapi32: RasEnumEntriesW / RasEnumConnectionsW */
            if (!g_api.RasEnumEntriesW || !g_api.RasEnumConnectionsW) { diff_emit("netp6", seed, step, "rasapi", 0, 0, "nodll"); break; }
            DWORD rc;
            if (rng_u32(&r, 2) == 0) {
                RASENTRYNAMEW entries[4];
                memset(entries, 0, sizeof(entries));
                entries[0].dwSize = sizeof(RASENTRYNAMEW);
                DWORD cb = sizeof(entries), cnt = 0;
                rc = g_api.RasEnumEntriesW(NULL, NULL, entries, &cb, &cnt);
            } else {
                RASCONNW conns[2];
                memset(conns, 0, sizeof(conns));
                conns[0].dwSize = sizeof(RASCONNW);
                DWORD cb = sizeof(conns), cnt = 0;
                rc = g_api.RasEnumConnectionsW(conns, &cb, &cnt);
            }
            diff_emit("netp6", seed, step, "ras_enum", (uint32_t)rc, 0, rc == 0 ? "ok" : "err");
            break;
        }
        case 9: { /* esent: JetCreateInstanceW / JetTerm */
            if (!g_api.JetCreateInstanceW || !g_api.JetTerm) { diff_emit("netp6", seed, step, "esent", 0, 0, "nodll"); break; }
            int s = (int)rng_u32(&r, 2);
            if (!jet_inst[s]) {
                WCHAR iname[48];
                swprintf(iname, 48, L"p7f4_jet_%lu_%d_%d", (unsigned long)g_pid, s, step);
                LONG rc = g_api.JetCreateInstanceW(&jet_inst[s], iname);
                if (rc != 0) jet_inst[s] = 0;
                diff_emit("netp6", seed, step, "jet_new", (uint32_t)rc, 0, rc == 0 ? "ok" : "err");
            } else {
                LONG rc = g_api.JetTerm(jet_inst[s]);
                jet_inst[s] = 0;
                diff_emit("netp6", seed, step, "jet_term", (uint32_t)rc, 0, rc == 0 ? "ok" : "err");
            }
            break;
        }
        case 10: { /* CredMan: CredWriteW */
            int s = (int)rng_u32(&r, 3);
            BYTE blob[16];
            for (int i = 0; i < 16; i++) blob[i] = (BYTE)((seed + step + i) & 0xFF);
            CREDENTIALW cred;
            memset(&cred, 0, sizeof(cred));
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = cred_names[s];
            cred.CredentialBlobSize = sizeof(blob);
            cred.CredentialBlob = blob;
            cred.Persist = CRED_PERSIST_SESSION;
            cred.UserName = (LPWSTR)L"p7f4_user";
            SetLastError(0);
            BOOL ok = CredWriteW(&cred, 0);
            DWORD gle = ok ? 0 : GetLastError();
            if (ok) cred_live[s] = 1;
            diff_emit("netp6", seed, step, "cred_write", ok ? 1u : 0u, gle, ok ? "ok" : "err");
            break;
        }
        case 11: { /* CredMan: CredReadW + CredEnumerateW + CredFree */
            int s = (int)rng_u32(&r, 3);
            PCREDENTIALW pcred = NULL;
            SetLastError(0);
            BOOL ok = CredReadW(cred_names[s], CRED_TYPE_GENERIC, 0, &pcred);
            DWORD gle = ok ? 0 : GetLastError();
            if (pcred) CredFree(pcred);
            WCHAR filt[64];
            swprintf(filt, 64, L"TitaniaP7F4_Test_%lu_*", (unsigned long)g_pid);
            DWORD cnt = 0;
            PCREDENTIALW *list = NULL;
            if (CredEnumerateW(filt, 0, &cnt, &list) && list) CredFree(list);
            diff_emit("netp6", seed, step, "cred_read", ok ? 1u : 0u, gle, ok ? "found" : "miss");
            break;
        }
        case 12: { /* CredMan: CredDeleteW */
            int s = (int)rng_u32(&r, 3);
            SetLastError(0);
            BOOL ok = CredDeleteW(cred_names[s], CRED_TYPE_GENERIC, 0);
            DWORD gle = ok ? 0 : GetLastError();
            if (ok) cred_live[s] = 0;
            diff_emit("netp6", seed, step, "cred_del", ok ? 1u : 0u, gle, ok ? "del" : "miss");
            break;
        }
        case 13: { /* rstrtmgr: RmStartSession / RmRegisterResources / RmGetList */
            if (!g_api.RmStartSession || !g_api.RmEndSession) { diff_emit("netp6", seed, step, "rstrtmgr", 0, 0, "nodll"); break; }
            DWORD rc = ERROR_SUCCESS;
            if (!rm_open) {
                WCHAR skey[64];
                memset(skey, 0, sizeof(skey));
                rc = g_api.RmStartSession(&rm_sess, 0, skey);
                if (rc == ERROR_SUCCESS) rm_open = 1;
            }
            if (rm_open) {
                if (g_api.RmRegisterResources) {
                    LPCWSTR files[1] = { rm_target_file };
                    rc = g_api.RmRegisterResources(rm_sess, 1, files, 0, NULL, 0, NULL);
                }
                if (g_api.RmGetList) {
                    UINT needed = 0, nproc = 0;
                    DWORD reason = 0;
                    g_api.RmGetList(rm_sess, &needed, &nproc, NULL, &reason);
                }
            }
            diff_emit("netp6", seed, step, "rm_op", (uint32_t)rc, 0, rm_open ? "open" : "err");
            break;
        }
        case 14: { /* rstrtmgr: RmEndSession */
            if (rm_open && g_api.RmEndSession) {
                DWORD rc = g_api.RmEndSession(rm_sess);
                rm_open = 0; rm_sess = 0;
                diff_emit("netp6", seed, step, "rm_end", (uint32_t)rc, 0, rc == 0 ? "ok" : "err");
            } else {
                diff_emit("netp6", seed, step, "rm_end", 0, 0, "idle");
            }
            break;
        }
        case 15: { /* cabinet: FDICreate / FDIDestroy */
            if (!g_api.FDICreate || !g_api.FDIDestroy) { diff_emit("netp6", seed, step, "cab_fdi", 0, 0, "nodll"); break; }
            if (!fdi_h) {
                CAB_ERF_ erf;
                memset(&erf, 0, sizeof(erf));
                fdi_h = g_api.FDICreate(cab_alloc, cab_free, fdi_open, fdi_rw, fdi_rw, fdi_close, fdi_seek, -1, &erf);
                diff_emit("netp6", seed, step, "fdi_new", fdi_h ? 1u : 0u, 0, fdi_h ? "ok" : "fail");
            } else {
                BOOL ok = g_api.FDIDestroy(fdi_h);
                fdi_h = NULL;
                diff_emit("netp6", seed, step, "fdi_del", ok ? 1u : 0u, 0, ok ? "ok" : "fail");
            }
            break;
        }
        case 16: { /* cabinet: FCICreate / FCIDestroy */
            if (!g_api.FCICreate || !g_api.FCIDestroy) { diff_emit("netp6", seed, step, "cab_fci", 0, 0, "nodll"); break; }
            if (!fci_h) {
                CAB_ERF_ erf;
                CAB_CCAB_ ccab;
                memset(&erf, 0, sizeof(erf));
                memset(&ccab, 0, sizeof(ccab));
                ccab.cb = 0x100000u;
                ccab.cbFolderThresh = 0x100000u;
                snprintf(ccab.szCab, sizeof(ccab.szCab), "p7f4.cab");
                snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", g_tmp_root_a);
                fci_h = g_api.FCICreate(&erf, fci_fp, cab_alloc, cab_free, fci_open, fci_read, fci_write,
                                        fci_close, fci_seek, fci_del, fci_tmp, &ccab, NULL);
                diff_emit("netp6", seed, step, "fci_new", fci_h ? 1u : 0u, 0, fci_h ? "ok" : "fail");
            } else {
                BOOL ok = g_api.FCIDestroy(fci_h);
                fci_h = NULL;
                diff_emit("netp6", seed, step, "fci_del", ok ? 1u : 0u, 0, ok ? "ok" : "fail");
            }
            break;
        }
        case 17: { /* webauthn.dll */
            if (!g_api.WebAuthNGetApiVersionNumber) { diff_emit("netp6", seed, step, "webauthn", 0, 0, "nodll"); break; }
            DWORD ver = g_api.WebAuthNGetApiVersionNumber();
            BOOL uvpa = FALSE;
            HRESULT hr = g_api.WebAuthNIsUvpa ? g_api.WebAuthNIsUvpa(&uvpa) : S_OK;
            diff_emit("netp6", seed, step, "webauthn", (uint32_t)hr, 0, ver > 0 ? (uvpa ? "uvpa" : "nouvpa") : "nover");
            break;
        }
        case 18: { /* BluetoothFindFirstRadio / BluetoothFindRadioClose */
            if (!g_api.BluetoothFindFirstRadio || !g_api.BluetoothFindRadioClose) {
                diff_emit("netp6", seed, step, "bt_radio", 0, 0, "nodll");
                break;
            }
            BT_FIND_RADIO_PARAMS_ prm;
            prm.dwSize = sizeof(prm);
            HANDLE hrad = NULL;
            SetLastError(0);
            HANDLE hfind = g_api.BluetoothFindFirstRadio(&prm, &hrad);
            DWORD gle = hfind ? 0 : GetLastError();
            if (hrad) CloseHandle(hrad);
            if (hfind) g_api.BluetoothFindRadioClose(hfind);
            diff_emit("netp6", seed, step, "bt_radio", hfind ? 1u : 0u, gle, hfind ? "found" : "none");
            break;
        }
        default: { /* UPnP: CoCreateInstance(CLSID_UPnPDeviceFinder) QI/Release */
            IUnknown *up = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_UPnPDeviceFinder_, NULL, CLSCTX_INPROC_SERVER,
                                          &kIID_IUPnPDeviceFinder_, (void **)&up);
            if (SUCCEEDED(hr) && up) {
                IUnknown *u = NULL, *bog = NULL;
                HRESULT q1 = IUnknown_QueryInterface(up, &kIID_IUnknown_, (void **)&u);
                HRESULT q2 = IUnknown_QueryInterface(up, &kIID_Bogus_, (void **)&bog);
                CHECK(q1 == S_OK && u != NULL, "UPnPDeviceFinder QI(IUnknown) failed");
                CHECK(q2 == E_NOINTERFACE && bog == NULL, "UPnPDeviceFinder QI(Bogus) should fail");
                if (u) IUnknown_Release(u);
                if (bog) IUnknown_Release(bog);
                IUnknown_Release(up);
            }
            diff_emit("netp6", seed, step, "upnp_df", (uint32_t)hr, 0, SUCCEEDED(hr) ? "ok" : "unreg");
            break;
        }
        }
    }

    /* Full cleanup per seed — 0 leaked handles, CredMan entries, COM objects, or sessions */
    for (int i = 0; i < 3; i++) {
        if (cred_live[i]) CredDeleteW(cred_names[i], CRED_TYPE_GENERIC, 0);
    }
    if (fci_h && g_api.FCIDestroy) g_api.FCIDestroy(fci_h);
    if (fdi_h && g_api.FDIDestroy) g_api.FDIDestroy(fdi_h);
    if (rm_open && g_api.RmEndSession) g_api.RmEndSession(rm_sess);
    for (int i = 0; i < 2; i++) if (jet_inst[i] && g_api.JetTerm) g_api.JetTerm(jet_inst[i]);
    if (qos_h && g_api.QOSCloseHandle) g_api.QOSCloseHandle(qos_h);
    if (http_grp && g_api.HttpCloseUrlGroup) g_api.HttpCloseUrlGroup(http_grp);
    if (http_sess && g_api.HttpCloseServerSession) g_api.HttpCloseServerSession(http_sess);
    while (http_init_cnt > 0 && g_api.HttpTerminate) { g_api.HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); http_init_cnt--; }
    if (fso) fso->v->Release(fso);
    if (dict) dict->v->Release(dict);
    for (int i = 0; i < 2; i++) {
        if (parses[i]) parses[i]->v->Release(parses[i]);
        if (scripts[i]) { scripts[i]->v->Close(scripts[i]); scripts[i]->v->Release(scripts[i]); }
    }
}

/* ================================================================== Deterministic Regressions */

static void run_regressions(const WCHAR *valid_mf, const WCHAR *rm_file)
{
    /* 1. D3DCompiler blob + valid compile + malformed rejection */
    if (g_api.D3DCreateBlob && g_api.D3DCompile) {
        ID3DBlob *b = NULL;
        CHECK(g_api.D3DCreateBlob(128, &b) == S_OK && b != NULL && ID3D10Blob_GetBufferSize(b) == 128,
              "D3DCreateBlob(128) regression");
        if (b) ID3D10Blob_Release(b);

        ID3DBlob *code = NULL, *err = NULL;
        HRESULT hr = g_api.D3DCompile(kHlslBad, strlen(kHlslBad), "bad.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &code, &err);
        CHECK(FAILED(hr) && code == NULL, "D3DCompile malformed HLSL must fail");
        if (code) ID3D10Blob_Release(code);
        if (err) ID3D10Blob_Release(err);
    }

    /* 2. DirectComposition device + visual + offset + commit */
    if (g_api.DCompositionCreateDevice) {
        IDCompDeviceC *dev = NULL;
        HRESULT hr = g_api.DCompositionCreateDevice(NULL, &kIID_IDCompositionDevice_, (void **)&dev);
        if (SUCCEEDED(hr) && dev) {
            IDCompVisualC *vis = NULL;
            CHECK(dev->v->CreateVisual(dev, &vis) == S_OK && vis != NULL, "DComp CreateVisual regression");
            if (vis) {
                CHECK(vis->v->SetOffsetX(vis, 12.5f) == S_OK, "DComp SetOffsetX regression");
                CHECK(vis->v->SetOffsetY(vis, 25.0f) == S_OK, "DComp SetOffsetY regression");
                vis->v->Release(vis);
            }
            CHECK(dev->v->Commit(dev) == S_OK, "DComp Commit regression");
            dev->v->Release(dev);
        }
    }

    /* 3. ActCtx create / activate / deactivate / release balance */
    {
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = valid_mf;
        HANDLE h = CreateActCtxW(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW valid manifest regression (gle=%lu)", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            CHECK(ActivateActCtx(h, &ck), "ActivateActCtx regression");
            CHECK(DeactivateActCtx(0, ck), "DeactivateActCtx regression");
            ReleaseActCtx(h);
        }
    }

    /* 4. CredMan write -> read -> delete roundtrip (0 leaks) */
    {
        WCHAR target[64];
        swprintf(target, 64, L"TitaniaP7F4_Reg_%lu", (unsigned long)g_pid);
        BYTE secret[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CREDENTIALW c;
        memset(&c, 0, sizeof(c));
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = target;
        c.CredentialBlobSize = sizeof(secret);
        c.CredentialBlob = secret;
        c.Persist = CRED_PERSIST_SESSION;
        c.UserName = (LPWSTR)L"reg_user";
        if (CredWriteW(&c, 0)) {
            PCREDENTIALW rd = NULL;
            CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &rd) && rd && rd->CredentialBlobSize == 8 &&
                  memcmp(rd->CredentialBlob, secret, 8) == 0, "CredReadW roundtrip regression");
            if (rd) CredFree(rd);
            CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0), "CredDeleteW cleanup regression");
        }
    }

    /* 5. Restart Manager + Cabinet FDI/FCI lifecycle */
    if (g_api.RmStartSession && g_api.RmRegisterResources && g_api.RmGetList && g_api.RmEndSession) {
        DWORD sh = 0;
        WCHAR skey[64] = {0};
        if (g_api.RmStartSession(&sh, 0, skey) == ERROR_SUCCESS) {
            LPCWSTR files[1] = { rm_file };
            CHECK(g_api.RmRegisterResources(sh, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources regression");
            UINT needed = 0, nproc = 0;
            DWORD reason = 0;
            DWORD rc = g_api.RmGetList(sh, &needed, &nproc, NULL, &reason);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA, "RmGetList regression rc=%lu", (unsigned long)rc);
            CHECK(g_api.RmEndSession(sh) == ERROR_SUCCESS, "RmEndSession regression");
        }
    }
    if (g_api.FDICreate && g_api.FDIDestroy) {
        CAB_ERF_ erf = {0};
        void *fdi = g_api.FDICreate(cab_alloc, cab_free, fdi_open, fdi_rw, fdi_rw, fdi_close, fdi_seek, -1, &erf);
        CHECK(fdi != NULL, "FDICreate regression");
        if (fdi) CHECK(g_api.FDIDestroy(fdi), "FDIDestroy regression");
    }
    if (g_api.FCICreate && g_api.FCIDestroy) {
        CAB_ERF_ erf = {0};
        CAB_CCAB_ ccab;
        memset(&ccab, 0, sizeof(ccab));
        ccab.cb = 0x100000u; ccab.cbFolderThresh = 0x100000u;
        snprintf(ccab.szCab, sizeof(ccab.szCab), "reg.cab");
        snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", g_tmp_root_a);
        void *fci = g_api.FCICreate(&erf, fci_fp, cab_alloc, cab_free, fci_open, fci_read, fci_write,
                                    fci_close, fci_seek, fci_del, fci_tmp, &ccab, NULL);
        CHECK(fci != NULL, "FCICreate regression");
        if (fci) CHECK(g_api.FCIDestroy(fci), "FCIDestroy regression");
        memset(&erf, 0, sizeof(erf));
        void *fci_bad = g_api.FCICreate(&erf, fci_fp, cab_alloc, cab_free, fci_open_fail, fci_read, fci_write,
                                        fci_close, fci_seek, fci_del, fci_tmp, &ccab, NULL);
        CHECK(fci_bad == NULL && erf.error && erf.oper == 4 /* FCIERR_TEMP_FILE */,
              "FCICreate failing pfnopen regression fci=%p err=%d oper=%d", fci_bad, (int)erf.error, erf.oper);
        if (fci_bad) g_api.FCIDestroy(fci_bad);
    }

    /* 6. Scripting.Dictionary + JScript/VBScript + urlmon FindMimeFromData regression */
    {
        IDictionaryC *d = NULL;
        if (SUCCEEDED(CoCreateInstance(&kCLSID_Dictionary_, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary_, (void **)&d)) && d) {
            VARIANT k, v, out;
            VariantInit(&k); VariantInit(&v); VariantInit(&out);
            k.vt = VT_BSTR; k.bstrVal = SysAllocString(L"alpha");
            v.vt = VT_I4; v.lVal = 99;
            CHECK(d->v->Add(d, &k, &v) == S_OK, "Dictionary.Add regression");
            CHECK(d->v->get_Item(d, &k, &out) == S_OK && out.vt == VT_I4 && out.lVal == 99, "Dictionary.Item regression");
            CHECK(d->v->RemoveAll(d) == S_OK, "Dictionary.RemoveAll regression");
            VariantClear(&k); VariantClear(&v); VariantClear(&out);
            d->v->Release(d);
        }
        IActiveScriptC *as = NULL;
        if (SUCCEEDED(CoCreateInstance(&kCLSID_JScript_, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript_, (void **)&as)) && as) {
            as->v->SetScriptSite(as, &g_script_site);
            IActiveScriptParseC *asp = NULL;
            if (SUCCEEDED(as->v->QueryInterface(as, &kIID_IActiveScriptParse_, (void **)&asp)) && asp) {
                CHECK(asp->v->InitNew(asp) == S_OK, "JScript InitNew regression");
                VARIANT res;
                VariantInit(&res);
                HRESULT hr = asp->v->ParseScriptText(asp, L"6 * 7", NULL, NULL, NULL, 0, 0, 0x20, &res, NULL);
                CHECK(SUCCEEDED(hr) && ((res.vt == VT_I4 && res.lVal == 42) || (res.vt == VT_I2 && res.iVal == 42)),
                      "JScript 6*7 regression hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
                VariantClear(&res);
                asp->v->Release(asp);
            }
            CHECK(as->v->Close(as) == S_OK, "JScript Close regression");
            as->v->Release(as);
        }
        if (g_api.FindMimeFromData) {
            char html[] = "<html><body>hello</body></html>";
            LPWSTR mime = NULL;
            CHECK(g_api.FindMimeFromData(NULL, L"test.html", html, (DWORD)strlen(html), NULL, 0, &mime, 0) == S_OK && mime != NULL,
                  "FindMimeFromData writable html buffer regression");
            if (mime) CoTaskMemFree(mime);
        }
    }
}

/* ================================================================== Main */

int main(int argc, char **argv)
{
    uint64_t base_seed = 1;
    int num_seeds = 32;
    int fixed_steps = 0;
    int regress_only = 0;
    unsigned pool_mask = 0xFu;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            base_seed = strtoull(argv[++i], NULL, 0);
        } else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            num_seeds = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) {
            fixed_steps = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--heavy")) {
            g_heavy = 1;
            num_seeds = 200;
        } else if (!strcmp(argv[i], "--diff-log")) {
            g_diff_log = 1;
        } else if (!strcmp(argv[i], "--regress-only")) {
            regress_only = 1;
        } else if (!strcmp(argv[i], "--pool") && i + 1 < argc) {
            const char *p = argv[++i];
            if (!strcmp(p, "gfx") || !strcmp(p, "0")) pool_mask = 1;
            else if (!strcmp(p, "audio") || !strcmp(p, "1")) pool_mask = 2;
            else if (!strcmp(p, "sysui") || !strcmp(p, "2")) pool_mask = 4;
            else if (!strcmp(p, "netp6") || !strcmp(p, "3")) pool_mask = 8;
            else pool_mask = 0xFu;
        }
    }

    g_pid = GetCurrentProcessId();
    init_dyn_apis();

    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co_hr), "CoInitializeEx failed hr=0x%08lx", (unsigned long)co_hr);

    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(g_tmp_root, MAX_PATH, L"%lsp7f4_fuzz_%lu", tmp_base, (unsigned long)g_pid);
    CreateDirectoryW(g_tmp_root, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_tmp_root, -1, g_tmp_root_a, sizeof(g_tmp_root_a), NULL, NULL);

    WCHAR valid_mf[MAX_PATH], bad_mf[MAX_PATH], rm_file[MAX_PATH];
    swprintf(valid_mf, MAX_PATH, L"%ls\\valid.manifest", g_tmp_root);
    swprintf(bad_mf,   MAX_PATH, L"%ls\\bad.manifest", g_tmp_root);
    swprintf(rm_file,  MAX_PATH, L"%ls\\rm_target.txt", g_tmp_root);
    write_bytes_w(valid_mf, kValidManifest, (DWORD)strlen(kValidManifest));
    write_bytes_w(bad_mf,   kBadManifest,   (DWORD)strlen(kBadManifest));
    write_bytes_w(rm_file,  "p7f4_rm", 7);

    run_regressions(valid_mf, rm_file);

    if (!regress_only) {
        if (pool_mask & 1) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_gfx_seed(base_seed + (uint64_t)i, fixed_steps);
        }
        if (pool_mask & 2) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_audio_seed(base_seed + (uint64_t)i, fixed_steps);
        }
        if (pool_mask & 4) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_sysui_seed(base_seed + (uint64_t)i, fixed_steps, valid_mf, bad_mf);
        }
        if (pool_mask & 8) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_netp6_seed(base_seed + (uint64_t)i, fixed_steps, rm_file);
        }
    }

    if (g_helper_hwnd) { DestroyWindow(g_helper_hwnd); g_helper_hwnd = NULL; }
    delete_tree_w(g_tmp_root);
    CoUninitialize();

    if (g_fails == 0) {
        if (!g_diff_log) {
            printf("TEST_P7F4_SEQ_FUZZ_GAPS_1440 OK (seeds=%d steps=%llu checks=%d)\n",
                   num_seeds, (unsigned long long)g_total_steps, g_checks);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P7F4_SEQ_FUZZ_GAPS_1440 FAILED (%d failures, %d checks, %llu steps)\n",
            g_fails, g_checks, (unsigned long long)g_total_steps);
    return 1;
}
