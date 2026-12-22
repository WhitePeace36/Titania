/*
 * Phase 7 Wave 7.2 Part 5: Differential Multi-Stage Stateful Sequence Fuzzer —
 * 2D Imaging / Printing / Older-3D, Desktop / Dialogs / Accessibility, & Legacy Video.
 *
 * Self-contained dual-arch (x86_64 + i386) and native Win11 (10.0.26100) stateful fuzzer:
 *   Pool 0 (img2d):  gdiplus, wic, d3d10, d3d12, d3drm, dxva2, mscms, prntvpt, GDI metafile, glu
 *   Pool 1 (desk):   comdlg32 (no Show), dialog/menu/nonclient, dde/trayicon/oledrag,
 *                    uiautomation/msctf/uxtheme/dwmapi/wintab32, propsys/shlwapi/shelllink
 *   Pool 2 (vidleg): wmvcore, avifil32/mmio, msvfw32, qedit/msdmo
 *
 * CLI:
 *   --seed <N>      base seed (sets single seed N)
 *   --seeds <K>     seeds per pool (default 32; --heavy sets 200)
 *   --steps <M>     fixed steps per seed (default 0 = 24..48 deterministic range)
 *   --heavy         200 seeds per pool
 *   --pool <name>   img2d | desk | vidleg | all (default all)
 *   --diff-log      emit canonical DIFF lines (fflush after every line)
 *   --regress-only  run deterministic regression checks only
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <commdlg.h>
#include <cderr.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <propsys.h>
#include <ddeml.h>
#include <mmsystem.h>
#include <vfw.h>
#include <wincodec.h>
#include <d3d10.h>
#include <d3d12.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <icm.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <msctf.h>
#include <uiautomation.h>
#include <wmsdkidl.h>
#include <dmo.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ================================================================== Globals & Harness */

static int g_fails = 0;
static int g_checks = 0;
static int g_diff_log = 0;
static int g_heavy = 0;
static uint64_t g_total_steps = 0;
static WCHAR g_tmp_root[MAX_PATH];

static const char * volatile g_cur_pool = "init";
static volatile uint64_t     g_cur_seed = 0;
static volatile int          g_cur_step = 0;
static const char * volatile g_cur_op   = "init";
static volatile LONG         g_wd_stop  = 0;
static DWORD                 g_wd_ms    = 180000;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d] (pool=%s seed=%llu step=%d op=%s): " fmt "\n", \
                __FILE__, __LINE__, g_cur_pool, (unsigned long long)g_cur_seed, \
                g_cur_step, g_cur_op, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct { uint64_t s; } Rng;

static void rng_seed(Rng *r, uint64_t pool_id, uint64_t seed)
{
    uint64_t v = (seed * 0x9E3779B97F4A7C15ULL) ^ ((pool_id + 1ULL) * 0xBF58476D1CE4E5B9ULL);
    v = (v ^ (v >> 30)) * 0xBF58476D1CE4E5B9ULL;
    v = (v ^ (v >> 27)) * 0x94D049BB133111EBULL;
    v ^= (v >> 31);
    r->s = v ? v : 0x2545F4914F6CDD1DULL;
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

static uint32_t crc32_buf(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}

static void diff_emit(const char *pool, uint64_t seed, int step, const char *op,
                      uint32_t ret, uint32_t gle, const char *state)
{
    g_total_steps++;
    if (g_diff_log) {
        printf("DIFF pool=%s seed=%llu step=%d op=%s ret=0x%08x gle=%u state=%s\n",
               pool, (unsigned long long)seed, step, op, ret, gle, state ? state : "-");
        fflush(stdout);
    }
}

static void set_ctx(const char *pool, uint64_t seed, int step, const char *op)
{
    g_cur_pool = pool;
    g_cur_seed = seed;
    g_cur_step = step;
    g_cur_op   = op;
}

static DWORD WINAPI watchdog_proc(LPVOID arg)
{
    (void)arg;
    DWORD elapsed = 0;
    while (elapsed < g_wd_ms) {
        if (InterlockedCompareExchange(&g_wd_stop, 0, 0))
            return 0;
        Sleep(100);
        elapsed += 100;
    }
    if (!InterlockedCompareExchange(&g_wd_stop, 0, 0)) {
        fprintf(stderr, "WATCHDOG TIMEOUT (%lums) at pool=%s seed=%llu step=%d op=%s\n",
                (unsigned long)g_wd_ms, g_cur_pool, (unsigned long long)g_cur_seed,
                g_cur_step, g_cur_op);
        fflush(stderr);
        ExitProcess(99);
    }
    return 0;
}

static void pump_messages(void)
{
    MSG msg;
    int lim = 24;
    while (lim-- > 0 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void delete_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    if (_snwprintf(pat, MAX_PATH, L"%ls\\*", dir) <= 0) return;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            if (_snwprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName) <= 0) continue;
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

/* ================================================================== Compact C ABI / GUIDs */

/* GDI+ flat C ABI */
typedef int      GpStatus;
typedef uint32_t GpARGB;
typedef float    GpREAL;
typedef int      GpPixelFormat;
#define GP_PIXFMT_32BPP_ARGB 0x0026200A
#define GP_PIXFMT_24BPP_RGB  0x00021808
#define GP_UNIT_PIXEL        2

typedef struct {
    UINT32 GdiplusVersion;
    void  *DebugEventCallback;
    BOOL   SuppressBackgroundThread;
    BOOL   SuppressExternalCodecs;
} GpStartupInput;

typedef struct {
    void *NotificationHook;
    void *NotificationUnhook;
} GpStartupOutput;

/* qedit IAMTimeline C ABI */
static const GUID kCLSID_AMTimeline     = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kIID_IAMTimeline      = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kIID_IAMTimelineObj   = { 0x78530b77, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };

typedef struct IAMTimelineObjC IAMTimelineObjC;
typedef struct IAMTimelineObjCVtbl {
    HRESULT (WINAPI *QueryInterface)(IAMTimelineObjC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimelineObjC *);
    ULONG   (WINAPI *Release)(IAMTimelineObjC *);
    HRESULT (WINAPI *GetStartStop)(IAMTimelineObjC *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetStartStop2)(IAMTimelineObjC *, double *, double *);
    HRESULT (WINAPI *FixTimes)(IAMTimelineObjC *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *FixTimes2)(IAMTimelineObjC *, double *, double *);
    HRESULT (WINAPI *SetStartStop)(IAMTimelineObjC *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *SetStartStop2)(IAMTimelineObjC *, double, double);
    HRESULT (WINAPI *GetPropertySetter)(IAMTimelineObjC *, void **);
    HRESULT (WINAPI *SetPropertySetter)(IAMTimelineObjC *, void *);
    HRESULT (WINAPI *GetSubObject)(IAMTimelineObjC *, IUnknown **);
    HRESULT (WINAPI *SetSubObject)(IAMTimelineObjC *, IUnknown *);
    HRESULT (WINAPI *SetSubObjectGUID)(IAMTimelineObjC *, GUID);
    HRESULT (WINAPI *SetSubObjectGUIDB)(IAMTimelineObjC *, BSTR);
    HRESULT (WINAPI *GetSubObjectGUID)(IAMTimelineObjC *, GUID *);
    HRESULT (WINAPI *GetSubObjectGUIDB)(IAMTimelineObjC *, BSTR *);
    HRESULT (WINAPI *GetSubObjectLoaded)(IAMTimelineObjC *, BOOL *);
    HRESULT (WINAPI *GetTimelineType)(IAMTimelineObjC *, DWORD *);
    HRESULT (WINAPI *SetTimelineType)(IAMTimelineObjC *, DWORD);
    HRESULT (WINAPI *GetUserID)(IAMTimelineObjC *, LONG *);
    HRESULT (WINAPI *SetUserID)(IAMTimelineObjC *, LONG);
    HRESULT (WINAPI *GetGenID)(IAMTimelineObjC *, GUID *);
    HRESULT (WINAPI *GetUserName)(IAMTimelineObjC *, BSTR *);
    HRESULT (WINAPI *SetUserName)(IAMTimelineObjC *, BSTR);
    HRESULT (WINAPI *GetUserData)(IAMTimelineObjC *, BYTE *, LONG *);
    HRESULT (WINAPI *SetUserData)(IAMTimelineObjC *, BYTE *, LONG);
    HRESULT (WINAPI *GetMuted)(IAMTimelineObjC *, BOOL *);
    HRESULT (WINAPI *SetMuted)(IAMTimelineObjC *, BOOL);
    HRESULT (WINAPI *GetLocked)(IAMTimelineObjC *, BOOL *);
    HRESULT (WINAPI *SetLocked)(IAMTimelineObjC *, BOOL);
    HRESULT (WINAPI *GetDirtyRange)(IAMTimelineObjC *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetDirtyRange2)(IAMTimelineObjC *, double *, double *);
    HRESULT (WINAPI *SetDirtyRange)(IAMTimelineObjC *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *SetDirtyRange2)(IAMTimelineObjC *, double, double);
    HRESULT (WINAPI *ClearDirty)(IAMTimelineObjC *);
    HRESULT (WINAPI *Remove)(IAMTimelineObjC *);
    HRESULT (WINAPI *RemoveAll)(IAMTimelineObjC *);
    HRESULT (WINAPI *GetTimelineNoRef)(IAMTimelineObjC *, void **);
    HRESULT (WINAPI *GetGroupIBelongTo)(IAMTimelineObjC *, void **);
    HRESULT (WINAPI *GetEmbedDepth)(IAMTimelineObjC *, LONG *);
} IAMTimelineObjCVtbl;
struct IAMTimelineObjC { const IAMTimelineObjCVtbl *v; };

typedef struct IAMTimelineC IAMTimelineC;
typedef struct IAMTimelineCVtbl {
    HRESULT (WINAPI *QueryInterface)(IAMTimelineC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimelineC *);
    ULONG   (WINAPI *Release)(IAMTimelineC *);
    HRESULT (WINAPI *CreateEmptyNode)(IAMTimelineC *, IAMTimelineObjC **, DWORD);
    HRESULT (WINAPI *AddGroup)(IAMTimelineC *, IAMTimelineObjC *);
    HRESULT (WINAPI *RemGroupFromList)(IAMTimelineC *, IAMTimelineObjC *);
    HRESULT (WINAPI *GetGroup)(IAMTimelineC *, IAMTimelineObjC **, LONG);
    HRESULT (WINAPI *GetGroupCount)(IAMTimelineC *, LONG *);
    HRESULT (WINAPI *ClearAllGroups)(IAMTimelineC *);
    HRESULT (WINAPI *GetInsertMode)(IAMTimelineC *, LONG *);
    HRESULT (WINAPI *SetInsertMode)(IAMTimelineC *, LONG);
    HRESULT (WINAPI *EnableTransitions)(IAMTimelineC *, BOOL);
    HRESULT (WINAPI *TransitionsEnabled)(IAMTimelineC *, BOOL *);
    HRESULT (WINAPI *EnableEffects)(IAMTimelineC *, BOOL);
    HRESULT (WINAPI *EffectsEnabled)(IAMTimelineC *, BOOL *);
    HRESULT (WINAPI *SetInterestRange)(IAMTimelineC *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *GetDuration)(IAMTimelineC *, LONGLONG *);
    HRESULT (WINAPI *GetDuration2)(IAMTimelineC *, double *);
    HRESULT (WINAPI *SetDefaultFPS)(IAMTimelineC *, double);
    HRESULT (WINAPI *GetDefaultFPS)(IAMTimelineC *, double *);
} IAMTimelineCVtbl;
struct IAMTimelineC { const IAMTimelineCVtbl *v; };

/* D3DRM minimal C ABI (IUnknown + CreateFrame) */
typedef struct IDirect3DRMC IDirect3DRMC;
typedef struct IDirect3DRMCVtbl {
    HRESULT (WINAPI *QueryInterface)(IDirect3DRMC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirect3DRMC *);
    ULONG   (WINAPI *Release)(IDirect3DRMC *);
    HRESULT (WINAPI *CreateObject)(IDirect3DRMC *, REFCLSID, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *CreateFrame)(IDirect3DRMC *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *CreateMesh)(IDirect3DRMC *, IUnknown **);
    HRESULT (WINAPI *CreateMeshBuilder)(IDirect3DRMC *, IUnknown **);
} IDirect3DRMCVtbl;
struct IDirect3DRMC { const IDirect3DRMCVtbl *v; };

/* Extra GUIDs */
static const GUID kIID_IWMSyncReader    = { 0x9397f121, 0x7705, 0x4dc9, { 0xb0,0x49,0x98,0xb6,0x98,0x18,0x84,0x14 } };
static const GUID kIID_IWMHeaderInfo    = { 0x96406bda, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID kIID_IWMWriter        = { 0x96406bd4, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID kIID_IWMWriterAdv     = { 0x96406be3, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID kIID_UnknownDummy     = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };
static const GUID kDMOCAT_AUDIO_DECODER = { 0x57f2db8b, 0xe6bb, 0x4513, { 0x9d,0x43,0xdc,0xd2,0xa6,0x59,0x31,0x25 } };
static const GUID kDMOCAT_VIDEO_DECODER = { 0x4a69b442, 0x28be, 0x4991, { 0x96,0x9c,0xb5,0x00,0xad,0xf5,0xd8,0xa8 } };
static const GUID kDMOCAT_UNKNOWN       = { 0x77112233, 0x4455, 0x6677, { 0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff } };
static const GUID kMEDIATYPE_Audio      = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMEDIASUBTYPE_PCM     = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kFORMAT_WaveFormatEx  = { 0x05589f81, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID kIID_IPropertyStore   = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };

/* ================================================================== Dynamic API Table */

typedef struct {
    /* gdiplus.dll */
    HMODULE m_gdiplus;
    GpStatus (WINAPI *GdiplusStartup)(ULONG_PTR *, const GpStartupInput *, GpStartupOutput *);
    void     (WINAPI *GdiplusShutdown)(ULONG_PTR);
    GpStatus (WINAPI *GdipCreateBitmapFromScan0)(INT, INT, INT, GpPixelFormat, BYTE *, void **);
    GpStatus (WINAPI *GdipGetImageGraphicsContext)(void *, void **);
    GpStatus (WINAPI *GdipCreatePen1)(GpARGB, GpREAL, INT, void **);
    GpStatus (WINAPI *GdipCreateSolidFill)(GpARGB, void **);
    GpStatus (WINAPI *GdipCreatePath)(INT, void **);
    GpStatus (WINAPI *GdipAddPathRectangle)(void *, GpREAL, GpREAL, GpREAL, GpREAL);
    GpStatus (WINAPI *GdipDrawPath)(void *, void *, void *);
    GpStatus (WINAPI *GdipFillPath)(void *, void *, void *);
    GpStatus (WINAPI *GdipCreateRegionPath)(void *, void **);
    GpStatus (WINAPI *GdipCombineRegionRect)(void *, const float *, INT);
    GpStatus (WINAPI *GdipCreateImageAttributes)(void **);
    GpStatus (WINAPI *GdipCloneBitmapAreaI)(INT, INT, INT, INT, GpPixelFormat, void *, void **);
    GpStatus (WINAPI *GdipBitmapGetPixel)(void *, INT, INT, GpARGB *);
    GpStatus (WINAPI *GdipDeleteGraphics)(void *);
    GpStatus (WINAPI *GdipDeletePen)(void *);
    GpStatus (WINAPI *GdipDeleteBrush)(void *);
    GpStatus (WINAPI *GdipDeletePath)(void *);
    GpStatus (WINAPI *GdipDeleteRegion)(void *);
    GpStatus (WINAPI *GdipDisposeImageAttributes)(void *);
    GpStatus (WINAPI *GdipDisposeImage)(void *);

    /* d3d10.dll / d3d12.dll / d3drm.dll / dxva2.dll */
    HMODULE m_d3d10;
    HRESULT (WINAPI *D3D10CreateDevice)(IDXGIAdapter *, D3D10_DRIVER_TYPE, HMODULE, UINT, UINT, ID3D10Device **);
    HMODULE m_d3d12;
    HRESULT (WINAPI *D3D12CreateDevice)(IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **);
    HMODULE m_d3drm;
    HRESULT (WINAPI *Direct3DRMCreate)(IDirect3DRMC **);
    HMODULE m_dxva2;
    HRESULT (WINAPI *DXVA2CreateDirect3DDeviceManager9)(UINT *, IDirect3DDeviceManager9 **);

    /* mscms.dll / prntvpt.dll / glu32.dll */
    HMODULE m_mscms;
    HPROFILE (WINAPI *OpenColorProfileW)(PPROFILE, DWORD, DWORD, DWORD);
    BOOL     (WINAPI *CloseColorProfile)(HPROFILE);
    BOOL     (WINAPI *GetStandardColorSpaceProfileW)(PCWSTR, DWORD, PWSTR, PDWORD);
    HMODULE m_prntvpt;
    HRESULT  (WINAPI *PTOpenProvider)(PCWSTR, DWORD, HANDLE *);
    HRESULT  (WINAPI *PTCloseProvider)(HANDLE);
    HMODULE m_glu32;
    void    *(WINAPI *gluNewTess)(void);
    void     (WINAPI *gluDeleteTess)(void *);
    void    *(WINAPI *gluNewQuadric)(void);
    void     (WINAPI *gluDeleteQuadric)(void *);

    /* comdlg32.dll / uxtheme.dll / dwmapi.dll / msctf.dll / propsys.dll / wintab32.dll / ole32.dll */
    HMODULE m_comdlg32;
    DWORD   (WINAPI *CommDlgExtendedError)(void);
    BOOL    (WINAPI *GetOpenFileNameW)(LPOPENFILENAMEW);
    HMODULE m_uxtheme;
    HTHEME  (WINAPI *OpenThemeData)(HWND, LPCWSTR);
    BOOL    (WINAPI *IsThemeActive)(void);
    HRESULT (WINAPI *CloseThemeData)(HTHEME);
    HMODULE m_dwmapi;
    HRESULT (WINAPI *DwmIsCompositionEnabled)(BOOL *);
    HRESULT (WINAPI *DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);
    HRESULT (WINAPI *DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    HMODULE m_msctf;
    HRESULT (WINAPI *TF_CreateThreadMgr)(ITfThreadMgr **);
    HMODULE m_propsys;
    HRESULT (WINAPI *PSCreateMemoryPropertyStore)(REFIID, void **);
    HMODULE m_wintab32;
    UINT    (WINAPI *WTInfoW)(UINT, UINT, LPVOID);
    HMODULE m_ole32;
    HRESULT (WINAPI *RegisterDragDrop)(HWND, LPDROPTARGET);
    HRESULT (WINAPI *RevokeDragDrop)(HWND);

    /* wmvcore.dll / avifil32.dll / msvfw32.dll / msdmo.dll */
    HMODULE m_wmvcore;
    HRESULT (WINAPI *WMCreateProfileManager)(IWMProfileManager **);
    HRESULT (WINAPI *WMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader **);
    HRESULT (WINAPI *WMCreateWriter)(IUnknown *, IWMWriter **);
    HMODULE m_avifil32;
    void    (WINAPI *AVIFileInit)(void);
    void    (WINAPI *AVIFileExit)(void);
    HMODULE m_msvfw32;
    BOOL    (WINAPI *ICInfo)(DWORD, DWORD, ICINFO *);
    HIC     (WINAPI *ICOpen)(DWORD, DWORD, UINT);
    LRESULT (WINAPI *ICClose)(HIC);
    HDRAWDIB (WINAPI *DrawDibOpen)(void);
    BOOL     (WINAPI *DrawDibClose)(HDRAWDIB);
    HMODULE m_msdmo;
    HRESULT (WINAPI *DMOEnum)(REFGUID, DWORD, DWORD, const DMO_PARTIAL_MEDIATYPE *, DWORD, const DMO_PARTIAL_MEDIATYPE *, IEnumDMO **);
    HRESULT (WINAPI *MoInitMediaType)(DMO_MEDIA_TYPE *, DWORD);
    HRESULT (WINAPI *MoCopyMediaType)(DMO_MEDIA_TYPE *, const DMO_MEDIA_TYPE *);
    HRESULT (WINAPI *MoFreeMediaType)(DMO_MEDIA_TYPE *);
} DynApi;

static DynApi g_api;

#define LOAD_FN(mod, field) do { \
    if (mod) { \
        FARPROC fp_ = GetProcAddress((mod), #field); \
        memcpy(&g_api.field, &fp_, sizeof(fp_)); \
    } \
} while (0)

static void init_dyn_apis(void)
{
    memset(&g_api, 0, sizeof(g_api));

    g_api.m_gdiplus = LoadLibraryA("gdiplus.dll");
    LOAD_FN(g_api.m_gdiplus, GdiplusStartup);
    LOAD_FN(g_api.m_gdiplus, GdiplusShutdown);
    LOAD_FN(g_api.m_gdiplus, GdipCreateBitmapFromScan0);
    LOAD_FN(g_api.m_gdiplus, GdipGetImageGraphicsContext);
    LOAD_FN(g_api.m_gdiplus, GdipCreatePen1);
    LOAD_FN(g_api.m_gdiplus, GdipCreateSolidFill);
    LOAD_FN(g_api.m_gdiplus, GdipCreatePath);
    LOAD_FN(g_api.m_gdiplus, GdipAddPathRectangle);
    LOAD_FN(g_api.m_gdiplus, GdipDrawPath);
    LOAD_FN(g_api.m_gdiplus, GdipFillPath);
    LOAD_FN(g_api.m_gdiplus, GdipCreateRegionPath);
    LOAD_FN(g_api.m_gdiplus, GdipCombineRegionRect);
    LOAD_FN(g_api.m_gdiplus, GdipCreateImageAttributes);
    LOAD_FN(g_api.m_gdiplus, GdipCloneBitmapAreaI);
    LOAD_FN(g_api.m_gdiplus, GdipBitmapGetPixel);
    LOAD_FN(g_api.m_gdiplus, GdipDeleteGraphics);
    LOAD_FN(g_api.m_gdiplus, GdipDeletePen);
    LOAD_FN(g_api.m_gdiplus, GdipDeleteBrush);
    LOAD_FN(g_api.m_gdiplus, GdipDeletePath);
    LOAD_FN(g_api.m_gdiplus, GdipDeleteRegion);
    LOAD_FN(g_api.m_gdiplus, GdipDisposeImageAttributes);
    LOAD_FN(g_api.m_gdiplus, GdipDisposeImage);

    g_api.m_d3d10 = LoadLibraryA("d3d10.dll");
    LOAD_FN(g_api.m_d3d10, D3D10CreateDevice);

    g_api.m_d3d12 = LoadLibraryA("d3d12.dll");
    LOAD_FN(g_api.m_d3d12, D3D12CreateDevice);

    g_api.m_d3drm = LoadLibraryA("d3drm.dll");
    LOAD_FN(g_api.m_d3drm, Direct3DRMCreate);

    g_api.m_dxva2 = LoadLibraryA("dxva2.dll");
    LOAD_FN(g_api.m_dxva2, DXVA2CreateDirect3DDeviceManager9);

    g_api.m_mscms = LoadLibraryA("mscms.dll");
    LOAD_FN(g_api.m_mscms, OpenColorProfileW);
    LOAD_FN(g_api.m_mscms, CloseColorProfile);
    LOAD_FN(g_api.m_mscms, GetStandardColorSpaceProfileW);

    g_api.m_prntvpt = LoadLibraryA("prntvpt.dll");
    LOAD_FN(g_api.m_prntvpt, PTOpenProvider);
    LOAD_FN(g_api.m_prntvpt, PTCloseProvider);

    g_api.m_glu32 = LoadLibraryA("glu32.dll");
    LOAD_FN(g_api.m_glu32, gluNewTess);
    LOAD_FN(g_api.m_glu32, gluDeleteTess);
    LOAD_FN(g_api.m_glu32, gluNewQuadric);
    LOAD_FN(g_api.m_glu32, gluDeleteQuadric);

    g_api.m_comdlg32 = LoadLibraryA("comdlg32.dll");
    LOAD_FN(g_api.m_comdlg32, CommDlgExtendedError);
    LOAD_FN(g_api.m_comdlg32, GetOpenFileNameW);

    g_api.m_uxtheme = LoadLibraryA("uxtheme.dll");
    LOAD_FN(g_api.m_uxtheme, OpenThemeData);
    LOAD_FN(g_api.m_uxtheme, IsThemeActive);
    LOAD_FN(g_api.m_uxtheme, CloseThemeData);

    g_api.m_dwmapi = LoadLibraryA("dwmapi.dll");
    LOAD_FN(g_api.m_dwmapi, DwmIsCompositionEnabled);
    LOAD_FN(g_api.m_dwmapi, DwmGetWindowAttribute);
    LOAD_FN(g_api.m_dwmapi, DwmSetWindowAttribute);

    g_api.m_msctf = LoadLibraryA("msctf.dll");
    LOAD_FN(g_api.m_msctf, TF_CreateThreadMgr);

    g_api.m_propsys = LoadLibraryA("propsys.dll");
    LOAD_FN(g_api.m_propsys, PSCreateMemoryPropertyStore);

    g_api.m_wintab32 = LoadLibraryA("wintab32.dll");
    LOAD_FN(g_api.m_wintab32, WTInfoW);

    g_api.m_ole32 = LoadLibraryA("ole32.dll");
    LOAD_FN(g_api.m_ole32, RegisterDragDrop);
    LOAD_FN(g_api.m_ole32, RevokeDragDrop);

    g_api.m_wmvcore = LoadLibraryA("wmvcore.dll");
    LOAD_FN(g_api.m_wmvcore, WMCreateProfileManager);
    LOAD_FN(g_api.m_wmvcore, WMCreateSyncReader);
    LOAD_FN(g_api.m_wmvcore, WMCreateWriter);

    g_api.m_avifil32 = LoadLibraryA("avifil32.dll");
    LOAD_FN(g_api.m_avifil32, AVIFileInit);
    LOAD_FN(g_api.m_avifil32, AVIFileExit);

    g_api.m_msvfw32 = LoadLibraryA("msvfw32.dll");
    LOAD_FN(g_api.m_msvfw32, ICInfo);
    LOAD_FN(g_api.m_msvfw32, ICOpen);
    LOAD_FN(g_api.m_msvfw32, ICClose);
    LOAD_FN(g_api.m_msvfw32, DrawDibOpen);
    LOAD_FN(g_api.m_msvfw32, DrawDibClose);

    g_api.m_msdmo = LoadLibraryA("msdmo.dll");
    LOAD_FN(g_api.m_msdmo, DMOEnum);
    LOAD_FN(g_api.m_msdmo, MoInitMediaType);
    LOAD_FN(g_api.m_msdmo, MoCopyMediaType);
    LOAD_FN(g_api.m_msdmo, MoFreeMediaType);
}

/* ================================================================== Helper COM Objects */

/* Minimal in-process IDropTarget */
typedef struct {
    IDropTarget iface;
    LONG refs;
} MiniDropTarget;

static HRESULT WINAPI dt_qi(IDropTarget *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        *out = self;
        IDropTarget_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dt_addref(IDropTarget *self) { return (ULONG)InterlockedIncrement(&((MiniDropTarget *)self)->refs); }
static ULONG WINAPI dt_release(IDropTarget *self)
{
    MiniDropTarget *dt = (MiniDropTarget *)self;
    LONG r = InterlockedDecrement(&dt->refs);
    if (r == 0) free(dt);
    return (ULONG)r;
}
static HRESULT WINAPI dt_enter(IDropTarget *s, IDataObject *d, DWORD k, POINTL p, DWORD *e)
{ (void)s; (void)d; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT WINAPI dt_over(IDropTarget *s, DWORD k, POINTL p, DWORD *e)
{ (void)s; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT WINAPI dt_leave(IDropTarget *s) { (void)s; return S_OK; }
static HRESULT WINAPI dt_drop(IDropTarget *s, IDataObject *d, DWORD k, POINTL p, DWORD *e)
{ (void)s; (void)d; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }

static const IDropTargetVtbl g_dt_vtbl = {
    dt_qi, dt_addref, dt_release, dt_enter, dt_over, dt_leave, dt_drop
};

static IDropTarget *create_mini_drop_target(void)
{
    MiniDropTarget *dt = (MiniDropTarget *)calloc(1, sizeof(*dt));
    if (!dt) return NULL;
    dt->iface.lpVtbl = (IDropTargetVtbl *)&g_dt_vtbl;
    dt->refs = 1;
    return &dt->iface;
}

/* Minimal in-process IFileDialogEvents */
typedef struct {
    IFileDialogEvents iface;
    LONG refs;
} MiniFileDlgEvents;

static HRESULT WINAPI fde_qi(IFileDialogEvents *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFileDialogEvents)) {
        *out = self;
        IFileDialogEvents_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fde_addref(IFileDialogEvents *self) { return (ULONG)InterlockedIncrement(&((MiniFileDlgEvents *)self)->refs); }
static ULONG WINAPI fde_release(IFileDialogEvents *self)
{
    MiniFileDlgEvents *e = (MiniFileDlgEvents *)self;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI fde_ok(IFileDialogEvents *s, IFileDialog *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI fde_fc(IFileDialogEvents *s, IFileDialog *d, IShellItem *i) { (void)s; (void)d; (void)i; return S_OK; }
static HRESULT WINAPI fde_fch(IFileDialogEvents *s, IFileDialog *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI fde_sc(IFileDialogEvents *s, IFileDialog *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI fde_sv(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_SHAREVIOLATION_RESPONSE *r)
{ (void)s; (void)d; (void)i; if (r) *r = FDESVR_DEFAULT; return S_OK; }
static HRESULT WINAPI fde_tc(IFileDialogEvents *s, IFileDialog *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI fde_ow(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_OVERWRITE_RESPONSE *r)
{ (void)s; (void)d; (void)i; if (r) *r = FDEOR_DEFAULT; return S_OK; }

static const IFileDialogEventsVtbl g_fde_vtbl = {
    fde_qi, fde_addref, fde_release, fde_ok, fde_fc, fde_fch, fde_sc, fde_sv, fde_tc, fde_ow
};

static IFileDialogEvents *create_mini_fde(void)
{
    MiniFileDlgEvents *e = (MiniFileDlgEvents *)calloc(1, sizeof(*e));
    if (!e) return NULL;
    e->iface.lpVtbl = (IFileDialogEventsVtbl *)&g_fde_vtbl;
    e->refs = 1;
    return &e->iface;
}

/* ================================================================== Pool 0: img2d */

#define IMG2D_SLOTS 3

typedef struct {
    /* GDI+ state */
    ULONG_PTR gp_token;
    int       gp_started;
    void     *gp_bmp[IMG2D_SLOTS];
    BYTE     *gp_buf[IMG2D_SLOTS];
    int       gp_w[IMG2D_SLOTS];
    int       gp_h[IMG2D_SLOTS];
    void     *gp_gfx[IMG2D_SLOTS];
    int       gp_gfx_owner[IMG2D_SLOTS]; /* bitmap slot index or -1 */
    void     *gp_pen[IMG2D_SLOTS];
    void     *gp_brush[IMG2D_SLOTS];
    void     *gp_path[IMG2D_SLOTS];
    void     *gp_rgn[IMG2D_SLOTS];
    void     *gp_attr[IMG2D_SLOTS];

    /* WIC state */
    IWICImagingFactory *wic;
    IWICBitmap         *wic_bmp[IMG2D_SLOTS];
    IStream            *wic_stm[IMG2D_SLOTS];
    int                 wic_stm_fmt[IMG2D_SLOTS]; /* 0=png, 1=bmp */

    /* Older 3D & Imaging */
    ID3D10Device            *d3d10_dev;
    ID3D10Buffer            *d3d10_buf[IMG2D_SLOTS];
    ID3D12Device            *d3d12_dev;
    ID3D12CommandQueue      *d3d12_q;
    ID3D12CommandAllocator  *d3d12_alloc;
    ID3D12Fence             *d3d12_fence;
    IDirect3DRMC            *d3drm;
    IDirect3DDeviceManager9 *dxva2_mgr;
    HANDLE                   dxva2_dev;
    HPROFILE                 icc_prof[IMG2D_SLOTS];
    HANDLE                   pt_prov;
    HENHMETAFILE             emf[IMG2D_SLOTS];
    void                    *glu_tess[IMG2D_SLOTS];
    void                    *glu_quad[IMG2D_SLOTS];
} PoolImg2d;

static void gp_release_gfx_for_bmp(PoolImg2d *st, int bidx)
{
    for (int i = 0; i < IMG2D_SLOTS; i++) {
        if (st->gp_gfx[i] && st->gp_gfx_owner[i] == bidx) {
            if (g_api.GdipDeleteGraphics) g_api.GdipDeleteGraphics(st->gp_gfx[i]);
            st->gp_gfx[i] = NULL;
            st->gp_gfx_owner[i] = -1;
        }
    }
}

static void gp_destroy_all_objects(PoolImg2d *st)
{
    for (int i = 0; i < IMG2D_SLOTS; i++) {
        if (st->gp_gfx[i])   { if (g_api.GdipDeleteGraphics) g_api.GdipDeleteGraphics(st->gp_gfx[i]); st->gp_gfx[i] = NULL; st->gp_gfx_owner[i] = -1; }
        if (st->gp_pen[i])   { if (g_api.GdipDeletePen) g_api.GdipDeletePen(st->gp_pen[i]); st->gp_pen[i] = NULL; }
        if (st->gp_brush[i]) { if (g_api.GdipDeleteBrush) g_api.GdipDeleteBrush(st->gp_brush[i]); st->gp_brush[i] = NULL; }
        if (st->gp_path[i])  { if (g_api.GdipDeletePath) g_api.GdipDeletePath(st->gp_path[i]); st->gp_path[i] = NULL; }
        if (st->gp_rgn[i])   { if (g_api.GdipDeleteRegion) g_api.GdipDeleteRegion(st->gp_rgn[i]); st->gp_rgn[i] = NULL; }
        if (st->gp_attr[i])  { if (g_api.GdipDisposeImageAttributes) g_api.GdipDisposeImageAttributes(st->gp_attr[i]); st->gp_attr[i] = NULL; }
        if (st->gp_bmp[i])   { if (g_api.GdipDisposeImage) g_api.GdipDisposeImage(st->gp_bmp[i]); st->gp_bmp[i] = NULL; }
        if (st->gp_buf[i])   { free(st->gp_buf[i]); st->gp_buf[i] = NULL; }
        st->gp_w[i] = st->gp_h[i] = 0;
    }
}

static void img2d_cleanup(PoolImg2d *st)
{
    gp_destroy_all_objects(st);
    if (st->gp_started && g_api.GdiplusShutdown) {
        g_api.GdiplusShutdown(st->gp_token);
        st->gp_started = 0;
        st->gp_token = 0;
    }
    for (int i = 0; i < IMG2D_SLOTS; i++) {
        if (st->wic_bmp[i]) { IWICBitmap_Release(st->wic_bmp[i]); st->wic_bmp[i] = NULL; }
        if (st->wic_stm[i]) { IStream_Release(st->wic_stm[i]); st->wic_stm[i] = NULL; }
        if (st->d3d10_buf[i]) { ID3D10Buffer_Release(st->d3d10_buf[i]); st->d3d10_buf[i] = NULL; }
        if (st->icc_prof[i]) { if (g_api.CloseColorProfile) g_api.CloseColorProfile(st->icc_prof[i]); st->icc_prof[i] = NULL; }
        if (st->emf[i]) { DeleteEnhMetaFile(st->emf[i]); st->emf[i] = NULL; }
        if (st->glu_tess[i]) { if (g_api.gluDeleteTess) g_api.gluDeleteTess(st->glu_tess[i]); st->glu_tess[i] = NULL; }
        if (st->glu_quad[i]) { if (g_api.gluDeleteQuadric) g_api.gluDeleteQuadric(st->glu_quad[i]); st->glu_quad[i] = NULL; }
    }
    if (st->wic)         { IWICImagingFactory_Release(st->wic); st->wic = NULL; }
    if (st->d3d10_dev)   { ID3D10Device_Release(st->d3d10_dev); st->d3d10_dev = NULL; }
    if (st->d3d12_fence) { ID3D12Fence_Release(st->d3d12_fence); st->d3d12_fence = NULL; }
    if (st->d3d12_alloc) { ID3D12CommandAllocator_Release(st->d3d12_alloc); st->d3d12_alloc = NULL; }
    if (st->d3d12_q)     { ID3D12CommandQueue_Release(st->d3d12_q); st->d3d12_q = NULL; }
    if (st->d3d12_dev)   { ID3D12Device_Release(st->d3d12_dev); st->d3d12_dev = NULL; }
    if (st->d3drm)       { st->d3drm->v->Release(st->d3drm); st->d3drm = NULL; }
    if (st->dxva2_dev && st->dxva2_mgr) {
        IDirect3DDeviceManager9_CloseDeviceHandle(st->dxva2_mgr, st->dxva2_dev);
        st->dxva2_dev = NULL;
    }
    if (st->dxva2_mgr)   { IDirect3DDeviceManager9_Release(st->dxva2_mgr); st->dxva2_mgr = NULL; }
    if (st->pt_prov && g_api.PTCloseProvider) { g_api.PTCloseProvider(st->pt_prov); st->pt_prov = NULL; }
}

/* Build a minimal syntactically-structured 132-byte ICC header in memory */
static void build_mini_icc(BYTE *buf, DWORD len, uint32_t seed_bits)
{
    memset(buf, 0, len);
    /* Big-endian profile size */
    buf[0] = (BYTE)((len >> 24) & 0xFF);
    buf[1] = (BYTE)((len >> 16) & 0xFF);
    buf[2] = (BYTE)((len >> 8) & 0xFF);
    buf[3] = (BYTE)(len & 0xFF);
    /* Version 2.1.0.0 */
    buf[8] = 2; buf[9] = 0x10;
    /* Class 'mntr', color space 'RGB ', PCS 'XYZ ' */
    memcpy(buf + 12, "mntr", 4);
    memcpy(buf + 16, "RGB ", 4);
    memcpy(buf + 20, "XYZ ", 4);
    /* Signature 'acsp' at offset 36 */
    memcpy(buf + 36, (seed_bits & 1) ? "acsp" : "BAD!", 4);
    /* Tag count = 0 at offset 128 */
}

static void run_pool_img2d_seed(uint64_t seed, int fixed_steps,
                                ID3D10Device *shared_d3d10, ID3D12Device *shared_d3d12)
{
    Rng rng;
    rng_seed(&rng, 0, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (24 + (int)rng_u32(&rng, 25));

    PoolImg2d st;
    memset(&st, 0, sizeof(st));
    for (int i = 0; i < IMG2D_SLOTS; i++) st.gp_gfx_owner[i] = -1;

    /* Ensure GDI+ & WIC start up cleanly */
    if (g_api.GdiplusStartup) {
        GpStartupInput in = { 1, NULL, FALSE, FALSE };
        GpStartupOutput out = { 0 };
        if (g_api.GdiplusStartup(&st.gp_token, &in, &out) == 0)
            st.gp_started = 1;
    }
    CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                     &IID_IWICImagingFactory, (void **)&st.wic);

    /* Borrow ref to shared D3D10/D3D12 devices if created, to keep 200-seed sweeps fast */
    if (shared_d3d10) {
        ID3D10Device_AddRef(shared_d3d10);
        st.d3d10_dev = shared_d3d10;
    }
    if (shared_d3d12) {
        ID3D12Device_AddRef(shared_d3d12);
        st.d3d12_dev = shared_d3d12;
    }

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 22);
        int s0 = (int)rng_u32(&rng, IMG2D_SLOTS);
        int s1 = (int)rng_u32(&rng, IMG2D_SLOTS);
        char info[96];

        switch (op) {
        case 0: { /* gdiplus: startup / shutdown lifecycle */
            set_ctx("img2d", seed, step, "gp_lifecycle");
            if (!g_api.GdiplusStartup || !g_api.GdiplusShutdown) {
                diff_emit("img2d", seed, step, "gp_lifecycle", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.gp_started && rng_u32(&rng, 4) == 0) {
                gp_destroy_all_objects(&st);
                g_api.GdiplusShutdown(st.gp_token);
                st.gp_started = 0;
                st.gp_token = 0;
                diff_emit("img2d", seed, step, "gp_lifecycle", 0, 0, "shutdown");
            } else if (!st.gp_started) {
                GpStartupInput in = { 1, NULL, FALSE, FALSE };
                GpStartupOutput out = { 0 };
                GpStatus r = g_api.GdiplusStartup(&st.gp_token, &in, &out);
                if (r == 0) st.gp_started = 1;
                diff_emit("img2d", seed, step, "gp_lifecycle", (uint32_t)r, 0, st.gp_started ? "started" : "fail");
            } else {
                diff_emit("img2d", seed, step, "gp_lifecycle", 0, 0, "alive");
            }
            break;
        }
        case 1: { /* gdiplus: create bitmap from scan0 + optional clone */
            set_ctx("img2d", seed, step, "gp_bitmap");
            if (!st.gp_started || !g_api.GdipCreateBitmapFromScan0) {
                diff_emit("img2d", seed, step, "gp_bitmap", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            gp_release_gfx_for_bmp(&st, s0);
            if (st.gp_bmp[s0]) { g_api.GdipDisposeImage(st.gp_bmp[s0]); st.gp_bmp[s0] = NULL; }
            if (st.gp_buf[s0]) { free(st.gp_buf[s0]); st.gp_buf[s0] = NULL; }
            int w = 4 + (int)rng_u32(&rng, 29);
            int h = 4 + (int)rng_u32(&rng, 29);
            int stride = w * 4;
            BYTE *buf = (BYTE *)calloc(1, (size_t)stride * (size_t)h);
            if (buf) {
                for (int i = 0; i < stride * h; i++) buf[i] = (BYTE)((seed + (uint64_t)i * 13) & 0xFF);
            }
            void *bmp = NULL;
            GpStatus r = g_api.GdipCreateBitmapFromScan0(w, h, stride, GP_PIXFMT_32BPP_ARGB, buf, &bmp);
            if (r == 0 && bmp) {
                st.gp_bmp[s0] = bmp;
                st.gp_buf[s0] = buf;
                st.gp_w[s0] = w;
                st.gp_h[s0] = h;
                if (g_api.GdipCloneBitmapAreaI && s1 != s0 && rng_u32(&rng, 2) == 0) {
                    gp_release_gfx_for_bmp(&st, s1);
                    if (st.gp_bmp[s1]) { g_api.GdipDisposeImage(st.gp_bmp[s1]); st.gp_bmp[s1] = NULL; }
                    if (st.gp_buf[s1]) { free(st.gp_buf[s1]); st.gp_buf[s1] = NULL; }
                    int cw = w > 2 ? w / 2 : 1;
                    int ch = h > 2 ? h / 2 : 1;
                    void *cl = NULL;
                    GpStatus cr = g_api.GdipCloneBitmapAreaI(0, 0, cw, ch, GP_PIXFMT_32BPP_ARGB, bmp, &cl);
                    if (cr == 0 && cl) {
                        st.gp_bmp[s1] = cl;
                        st.gp_w[s1] = cw;
                        st.gp_h[s1] = ch;
                    }
                    snprintf(info, sizeof(info), "%dx%d_clone=%d", w, h, cr);
                } else {
                    snprintf(info, sizeof(info), "%dx%d", w, h);
                }
            } else {
                free(buf);
                snprintf(info, sizeof(info), "err");
            }
            diff_emit("img2d", seed, step, "gp_bitmap", (uint32_t)r, 0, info);
            break;
        }
        case 2: { /* gdiplus: create graphics context + pen + solid fill */
            set_ctx("img2d", seed, step, "gp_gfx_pen_brush");
            int bs = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.gp_bmp[bs]; k++) bs = (s0 + k) % IMG2D_SLOTS;
            if (!st.gp_started || !st.gp_bmp[bs] || !g_api.GdipGetImageGraphicsContext) {
                diff_emit("img2d", seed, step, "gp_gfx_pen_brush", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            if (st.gp_gfx[bs]) { g_api.GdipDeleteGraphics(st.gp_gfx[bs]); st.gp_gfx[bs] = NULL; st.gp_gfx_owner[bs] = -1; }
            void *gfx = NULL;
            GpStatus r = g_api.GdipGetImageGraphicsContext(st.gp_bmp[bs], &gfx);
            if (r == 0 && gfx) { st.gp_gfx[bs] = gfx; st.gp_gfx_owner[bs] = bs; }

            if (g_api.GdipCreatePen1) {
                if (st.gp_pen[bs]) { g_api.GdipDeletePen(st.gp_pen[bs]); st.gp_pen[bs] = NULL; }
                GpARGB col = 0xFF000000u | (rng_u32(&rng, 0x1000000u));
                g_api.GdipCreatePen1(col, 1.0f + (float)rng_u32(&rng, 4), GP_UNIT_PIXEL, &st.gp_pen[bs]);
            }
            if (g_api.GdipCreateSolidFill) {
                if (st.gp_brush[bs]) { g_api.GdipDeleteBrush(st.gp_brush[bs]); st.gp_brush[bs] = NULL; }
                GpARGB col = 0x80000000u | (rng_u32(&rng, 0x1000000u));
                g_api.GdipCreateSolidFill(col, &st.gp_brush[bs]);
            }
            snprintf(info, sizeof(info), "g=%d_p=%d_b=%d", st.gp_gfx[bs] != NULL, st.gp_pen[bs] != NULL, st.gp_brush[bs] != NULL);
            diff_emit("img2d", seed, step, "gp_gfx_pen_brush", (uint32_t)r, 0, info);
            break;
        }
        case 3: { /* gdiplus: path + add rect + draw/fill path */
            set_ctx("img2d", seed, step, "gp_path_draw");
            if (!st.gp_started || !g_api.GdipCreatePath) {
                diff_emit("img2d", seed, step, "gp_path_draw", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            if (!st.gp_path[s0]) {
                g_api.GdipCreatePath((int)rng_u32(&rng, 2), &st.gp_path[s0]);
            }
            GpStatus r = 0;
            if (st.gp_path[s0] && g_api.GdipAddPathRectangle) {
                float x = (float)rng_u32(&rng, 10);
                float y = (float)rng_u32(&rng, 10);
                float w = 2.0f + (float)rng_u32(&rng, 12);
                float h = 2.0f + (float)rng_u32(&rng, 12);
                r = g_api.GdipAddPathRectangle(st.gp_path[s0], x, y, w, h);
            }
            int gs = s1, ps = s0, brs = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.gp_gfx[gs]; k++) gs = (s1 + k) % IMG2D_SLOTS;
            for (int k = 1; k < IMG2D_SLOTS && !st.gp_pen[ps]; k++) ps = (s0 + k) % IMG2D_SLOTS;
            for (int k = 1; k < IMG2D_SLOTS && !st.gp_brush[brs]; k++) brs = (s0 + k) % IMG2D_SLOTS;
            GpStatus rd = 0, rf = 0;
            if (st.gp_gfx[gs] && st.gp_path[s0]) {
                if (st.gp_pen[ps] && g_api.GdipDrawPath)    rd = g_api.GdipDrawPath(st.gp_gfx[gs], st.gp_pen[ps], st.gp_path[s0]);
                if (st.gp_brush[brs] && g_api.GdipFillPath) rf = g_api.GdipFillPath(st.gp_gfx[gs], st.gp_brush[brs], st.gp_path[s0]);
            }
            snprintf(info, sizeof(info), "add=%d_d=%d_f=%d", r, rd, rf);
            diff_emit("img2d", seed, step, "gp_path_draw", (uint32_t)r, 0, info);
            break;
        }
        case 4: { /* gdiplus: region from path + combine rect + image attributes */
            set_ctx("img2d", seed, step, "gp_rgn_attr");
            if (!st.gp_started) {
                diff_emit("img2d", seed, step, "gp_rgn_attr", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            int ps = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.gp_path[ps]; k++) ps = (s0 + k) % IMG2D_SLOTS;
            GpStatus rr = 0, rc = 0, ra = 0;
            if (st.gp_path[ps] && g_api.GdipCreateRegionPath) {
                if (st.gp_rgn[s0]) { g_api.GdipDeleteRegion(st.gp_rgn[s0]); st.gp_rgn[s0] = NULL; }
                rr = g_api.GdipCreateRegionPath(st.gp_path[ps], &st.gp_rgn[s0]);
                if (rr == 0 && st.gp_rgn[s0] && g_api.GdipCombineRegionRect) {
                    float rectf[4] = { 1.0f, 1.0f, 8.0f, 8.0f };
                    rc = g_api.GdipCombineRegionRect(st.gp_rgn[s0], rectf, (int)rng_u32(&rng, 5));
                }
            }
            if (g_api.GdipCreateImageAttributes) {
                if (st.gp_attr[s0]) { g_api.GdipDisposeImageAttributes(st.gp_attr[s0]); st.gp_attr[s0] = NULL; }
                ra = g_api.GdipCreateImageAttributes(&st.gp_attr[s0]);
            }
            snprintf(info, sizeof(info), "rgn=%d_cmb=%d_att=%d", rr, rc, ra);
            diff_emit("img2d", seed, step, "gp_rgn_attr", (uint32_t)(rr | rc | ra), 0, info);
            break;
        }
        case 5: { /* gdiplus: dispose random slot */
            set_ctx("img2d", seed, step, "gp_delete");
            if (!st.gp_started) {
                diff_emit("img2d", seed, step, "gp_delete", 0, 0, "notinit");
                break;
            }
            int kind = (int)rng_u32(&rng, 7);
            if (kind == 0 && st.gp_gfx[s0]) { g_api.GdipDeleteGraphics(st.gp_gfx[s0]); st.gp_gfx[s0] = NULL; st.gp_gfx_owner[s0] = -1; }
            else if (kind == 1 && st.gp_pen[s0]) { g_api.GdipDeletePen(st.gp_pen[s0]); st.gp_pen[s0] = NULL; }
            else if (kind == 2 && st.gp_brush[s0]) { g_api.GdipDeleteBrush(st.gp_brush[s0]); st.gp_brush[s0] = NULL; }
            else if (kind == 3 && st.gp_path[s0]) { g_api.GdipDeletePath(st.gp_path[s0]); st.gp_path[s0] = NULL; }
            else if (kind == 4 && st.gp_rgn[s0]) { g_api.GdipDeleteRegion(st.gp_rgn[s0]); st.gp_rgn[s0] = NULL; }
            else if (kind == 5 && st.gp_attr[s0]) { g_api.GdipDisposeImageAttributes(st.gp_attr[s0]); st.gp_attr[s0] = NULL; }
            else if (kind == 6 && st.gp_bmp[s0]) {
                gp_release_gfx_for_bmp(&st, s0);
                g_api.GdipDisposeImage(st.gp_bmp[s0]); st.gp_bmp[s0] = NULL;
                free(st.gp_buf[s0]); st.gp_buf[s0] = NULL;
                st.gp_w[s0] = st.gp_h[s0] = 0;
            }
            snprintf(info, sizeof(info), "k=%d_s=%d", kind, s0);
            diff_emit("img2d", seed, step, "gp_delete", 0, 0, info);
            break;
        }
        case 6: { /* wic: CreateBitmap + Lock/write + CopyPixels */
            set_ctx("img2d", seed, step, "wic_bitmap");
            if (!st.wic) { diff_emit("img2d", seed, step, "wic_bitmap", 0xFFFFFFFFu, 0, "nowic"); break; }
            if (st.wic_bmp[s0]) { IWICBitmap_Release(st.wic_bmp[s0]); st.wic_bmp[s0] = NULL; }
            UINT w = 4u + rng_u32(&rng, 20);
            UINT h = 4u + rng_u32(&rng, 20);
            HRESULT hr = IWICImagingFactory_CreateBitmap(st.wic, w, h, &GUID_WICPixelFormat32bppBGRA,
                                                         WICBitmapCacheOnLoad, &st.wic_bmp[s0]);
            uint32_t crc = 0;
            if (SUCCEEDED(hr) && st.wic_bmp[s0]) {
                WICRect rc = { 0, 0, (INT)w, (INT)h };
                IWICBitmapLock *lk = NULL;
                if (SUCCEEDED(IWICBitmap_Lock(st.wic_bmp[s0], &rc, WICBitmapLockWrite, &lk)) && lk) {
                    UINT sz = 0; BYTE *ptr = NULL;
                    if (SUCCEEDED(IWICBitmapLock_GetDataPointer(lk, &sz, &ptr)) && ptr) {
                        for (UINT i = 0; i < sz; i++) ptr[i] = (BYTE)((seed + i * 7) & 0xFF);
                    }
                    IWICBitmapLock_Release(lk);
                }
                BYTE pix[24 * 24 * 4];
                UINT stride = w * 4;
                if (SUCCEEDED(IWICBitmap_CopyPixels(st.wic_bmp[s0], &rc, stride, stride * h, pix)))
                    crc = crc32_buf(pix, stride * h);
            }
            snprintf(info, sizeof(info), "%ux%u_%08x", w, h, crc);
            diff_emit("img2d", seed, step, "wic_bitmap", (uint32_t)hr, 0, info);
            break;
        }
        case 7: { /* wic: FormatConverter + BitmapScaler */
            set_ctx("img2d", seed, step, "wic_conv_scale");
            int bs = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.wic_bmp[bs]; k++) bs = (s0 + k) % IMG2D_SLOTS;
            if (!st.wic || !st.wic_bmp[bs]) {
                diff_emit("img2d", seed, step, "wic_conv_scale", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            IWICFormatConverter *conv = NULL;
            HRESULT hr = IWICImagingFactory_CreateFormatConverter(st.wic, &conv);
            HRESULT hr2 = S_OK;
            if (SUCCEEDED(hr) && conv) {
                hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)st.wic_bmp[bs],
                                                    &GUID_WICPixelFormat24bppRGB, WICBitmapDitherTypeNone,
                                                    NULL, 0.0, WICBitmapPaletteTypeCustom);
                IWICBitmapScaler *sc = NULL;
                if (SUCCEEDED(hr) && SUCCEEDED(IWICImagingFactory_CreateBitmapScaler(st.wic, &sc)) && sc) {
                    UINT sw = 2u + rng_u32(&rng, 10);
                    UINT sh = 2u + rng_u32(&rng, 10);
                    hr2 = IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)conv, sw, sh,
                                                      WICBitmapInterpolationModeFant);
                    if (SUCCEEDED(hr2)) {
                        BYTE outb[12 * 12 * 3];
                        UINT stride = sw * 3;
                        IWICBitmapScaler_CopyPixels(sc, NULL, stride, stride * sh, outb);
                    }
                    IWICBitmapScaler_Release(sc);
                }
                IWICFormatConverter_Release(conv);
            }
            snprintf(info, sizeof(info), "c=%08x_s=%08x", (uint32_t)hr, (uint32_t)hr2);
            diff_emit("img2d", seed, step, "wic_conv_scale", (uint32_t)hr, 0, info);
            break;
        }
        case 8: { /* wic: Encode PNG or BMP to IStream */
            set_ctx("img2d", seed, step, "wic_encode");
            int bs = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.wic_bmp[bs]; k++) bs = (s0 + k) % IMG2D_SLOTS;
            if (!st.wic || !st.wic_bmp[bs]) {
                diff_emit("img2d", seed, step, "wic_encode", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            if (st.wic_stm[s1]) { IStream_Release(st.wic_stm[s1]); st.wic_stm[s1] = NULL; }
            IStream *stm = NULL;
            HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            int use_bmp = (int)rng_u32(&rng, 2);
            const GUID *fmt = use_bmp ? &GUID_ContainerFormatBmp : &GUID_ContainerFormatPng;
            if (SUCCEEDED(hr) && stm) {
                IWICBitmapEncoder *enc = NULL;
                hr = IWICImagingFactory_CreateEncoder(st.wic, fmt, NULL, &enc);
                if (SUCCEEDED(hr) && enc) {
                    hr = IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
                    if (SUCCEEDED(hr)) {
                        IWICBitmapFrameEncode *frm = NULL;
                        hr = IWICBitmapEncoder_CreateNewFrame(enc, &frm, NULL);
                        if (SUCCEEDED(hr) && frm) {
                            hr = IWICBitmapFrameEncode_Initialize(frm, NULL);
                            if (SUCCEEDED(hr)) {
                                UINT bw = 0, bh = 0;
                                IWICBitmap_GetSize(st.wic_bmp[bs], &bw, &bh);
                                IWICBitmapFrameEncode_SetSize(frm, bw, bh);
                                WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
                                IWICBitmapFrameEncode_SetPixelFormat(frm, &pf);
                                hr = IWICBitmapFrameEncode_WriteSource(frm, (IWICBitmapSource *)st.wic_bmp[bs], NULL);
                                if (SUCCEEDED(hr)) hr = IWICBitmapFrameEncode_Commit(frm);
                            }
                            IWICBitmapFrameEncode_Release(frm);
                        }
                        if (SUCCEEDED(hr)) hr = IWICBitmapEncoder_Commit(enc);
                    }
                    IWICBitmapEncoder_Release(enc);
                }
                if (SUCCEEDED(hr)) {
                    st.wic_stm[s1] = stm;
                    st.wic_stm_fmt[s1] = use_bmp;
                } else {
                    IStream_Release(stm);
                }
            }
            snprintf(info, sizeof(info), "%s_s=%d", use_bmp ? "bmp" : "png", s1);
            diff_emit("img2d", seed, step, "wic_encode", (uint32_t)hr, 0, info);
            break;
        }
        case 9: { /* wic: Decode from IStream + GetFrame + CopyPixels + MetadataQueryReader */
            set_ctx("img2d", seed, step, "wic_decode");
            int ss = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.wic_stm[ss]; k++) ss = (s0 + k) % IMG2D_SLOTS;
            if (!st.wic || !st.wic_stm[ss]) {
                diff_emit("img2d", seed, step, "wic_decode", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(st.wic_stm[ss], z, STREAM_SEEK_SET, NULL);
            IWICBitmapDecoder *dec = NULL;
            HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(
                st.wic, st.wic_stm[ss], NULL, WICDecodeMetadataCacheOnLoad, &dec);
            UINT fw = 0, fh = 0;
            HRESULT mq_hr = E_FAIL;
            if (SUCCEEDED(hr) && dec) {
                IWICBitmapFrameDecode *frm = NULL;
                hr = IWICBitmapDecoder_GetFrame(dec, 0, &frm);
                if (SUCCEEDED(hr) && frm) {
                    IWICBitmapFrameDecode_GetSize(frm, &fw, &fh);
                    if (fw > 0 && fw <= 64 && fh > 0 && fh <= 64) {
                        BYTE *buf = (BYTE *)malloc((size_t)fw * (size_t)fh * 4);
                        if (buf) {
                            IWICBitmapFrameDecode_CopyPixels(frm, NULL, fw * 4, fw * fh * 4, buf);
                            free(buf);
                        }
                    }
                    IWICMetadataQueryReader *mqr = NULL;
                    mq_hr = IWICBitmapFrameDecode_GetMetadataQueryReader(frm, &mqr);
                    if (SUCCEEDED(mq_hr) && mqr) {
                        GUID cf = { 0 };
                        IWICMetadataQueryReader_GetContainerFormat(mqr, &cf);
                        IWICMetadataQueryReader_Release(mqr);
                    }
                    IWICBitmapFrameDecode_Release(frm);
                }
                IWICBitmapDecoder_Release(dec);
            }
            snprintf(info, sizeof(info), "%ux%u_mq=%d", fw, fh, SUCCEEDED(mq_hr) ? 1 : 0);
            diff_emit("img2d", seed, step, "wic_decode", (uint32_t)hr, 0, info);
            break;
        }
        case 10: { /* d3d10: CreateBuffer / Release on device */
            set_ctx("img2d", seed, step, "d3d10_buf");
            if (!st.d3d10_dev) {
                diff_emit("img2d", seed, step, "d3d10_buf", 0xFFFFFFFFu, 0, "nodev");
                break;
            }
            if (st.d3d10_buf[s0]) { ID3D10Buffer_Release(st.d3d10_buf[s0]); st.d3d10_buf[s0] = NULL; }
            D3D10_BUFFER_DESC bd;
            memset(&bd, 0, sizeof(bd));
            int bad = (rng_u32(&rng, 5) == 0);
            bd.ByteWidth = bad ? 0u : (16u * (1u + rng_u32(&rng, 16)));
            bd.Usage = D3D10_USAGE_DEFAULT;
            bd.BindFlags = (rng_u32(&rng, 2) == 0) ? D3D10_BIND_VERTEX_BUFFER : D3D10_BIND_CONSTANT_BUFFER;
            HRESULT hr = ID3D10Device_CreateBuffer(st.d3d10_dev, &bd, NULL, &st.d3d10_buf[s0]);
            snprintf(info, sizeof(info), "w=%u_ok=%d", bd.ByteWidth, SUCCEEDED(hr) ? 1 : 0);
            diff_emit("img2d", seed, step, "d3d10_buf", (uint32_t)hr, 0, info);
            break;
        }
        case 11: { /* d3d12: CreateCommandQueue / CreateCommandAllocator / CreateFence / Release */
            set_ctx("img2d", seed, step, "d3d12_objs");
            if (!st.d3d12_dev) {
                diff_emit("img2d", seed, step, "d3d12_objs", 0xFFFFFFFFu, 0, "nodev");
                break;
            }
            int sub = (int)rng_u32(&rng, 3);
            HRESULT hr = S_OK;
            if (sub == 0) {
                if (st.d3d12_q) { ID3D12CommandQueue_Release(st.d3d12_q); st.d3d12_q = NULL; }
                D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
                hr = ID3D12Device_CreateCommandQueue(st.d3d12_dev, &qd, &IID_ID3D12CommandQueue, (void **)&st.d3d12_q);
            } else if (sub == 1) {
                if (st.d3d12_alloc) { ID3D12CommandAllocator_Release(st.d3d12_alloc); st.d3d12_alloc = NULL; }
                hr = ID3D12Device_CreateCommandAllocator(st.d3d12_dev, D3D12_COMMAND_LIST_TYPE_DIRECT,
                                                         &IID_ID3D12CommandAllocator, (void **)&st.d3d12_alloc);
            } else {
                if (st.d3d12_fence) { ID3D12Fence_Release(st.d3d12_fence); st.d3d12_fence = NULL; }
                hr = ID3D12Device_CreateFence(st.d3d12_dev, rng_u32(&rng, 100), D3D12_FENCE_FLAG_NONE,
                                              &IID_ID3D12Fence, (void **)&st.d3d12_fence);
            }
            snprintf(info, sizeof(info), "sub=%d_ok=%d", sub, SUCCEEDED(hr) ? 1 : 0);
            diff_emit("img2d", seed, step, "d3d12_objs", (uint32_t)hr, 0, info);
            break;
        }
        case 12: { /* d3drm: Direct3DRMCreate + CreateFrame + Release */
            set_ctx("img2d", seed, step, "d3drm_scene");
            if (!g_api.Direct3DRMCreate) {
                diff_emit("img2d", seed, step, "d3drm_scene", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.d3drm) {
                hr = g_api.Direct3DRMCreate(&st.d3drm);
            }
            HRESULT fhr = S_OK;
            if (st.d3drm) {
                IUnknown *frm = NULL;
                fhr = st.d3drm->v->CreateFrame(st.d3drm, NULL, &frm);
                if (SUCCEEDED(fhr) && frm) IUnknown_Release(frm);
                if (rng_u32(&rng, 3) == 0) {
                    st.d3drm->v->Release(st.d3drm);
                    st.d3drm = NULL;
                }
            }
            snprintf(info, sizeof(info), "f=%08x_alive=%d", (uint32_t)fhr, st.d3drm != NULL);
            diff_emit("img2d", seed, step, "d3drm_scene", (uint32_t)hr, 0, info);
            break;
        }
        case 13: { /* dxva2: DXVA2CreateDirect3DDeviceManager9 + Open/Test/Close */
            set_ctx("img2d", seed, step, "dxva2_mgr");
            if (!g_api.DXVA2CreateDirect3DDeviceManager9) {
                diff_emit("img2d", seed, step, "dxva2_mgr", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.dxva2_mgr) {
                UINT tok = 0;
                hr = g_api.DXVA2CreateDirect3DDeviceManager9(&tok, &st.dxva2_mgr);
            }
            HRESULT ohr = S_OK;
            if (st.dxva2_mgr) {
                if (!st.dxva2_dev) {
                    ohr = IDirect3DDeviceManager9_OpenDeviceHandle(st.dxva2_mgr, &st.dxva2_dev);
                } else {
                    ohr = IDirect3DDeviceManager9_TestDevice(st.dxva2_mgr, st.dxva2_dev);
                    if (rng_u32(&rng, 2) == 0) {
                        IDirect3DDeviceManager9_CloseDeviceHandle(st.dxva2_mgr, st.dxva2_dev);
                        st.dxva2_dev = NULL;
                    }
                }
            }
            snprintf(info, sizeof(info), "op=%08x_h=%d", (uint32_t)ohr, st.dxva2_dev != NULL);
            diff_emit("img2d", seed, step, "dxva2_mgr", (uint32_t)hr, 0, info);
            break;
        }
        case 14: { /* mscms: GetStandardColorSpaceProfileW */
            set_ctx("img2d", seed, step, "mscms_std");
            if (!g_api.GetStandardColorSpaceProfileW) {
                diff_emit("img2d", seed, step, "mscms_std", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            WCHAR prof[MAX_PATH];
            DWORD sz = sizeof(prof);
            DWORD cs = (rng_u32(&rng, 2) == 0) ? 0x73524742u /* LCS_sRGB */ : 0x57696E20u /* LCS_WINDOWS_COLOR_SPACE */;
            SetLastError(0);
            BOOL ok = g_api.GetStandardColorSpaceProfileW(NULL, cs, prof, &sz);
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(info, sizeof(info), "ok=%d_len=%u", ok ? 1 : 0, ok ? (unsigned)wcslen(prof) : 0u);
            diff_emit("img2d", seed, step, "mscms_std", ok ? 1u : 0u, gle, info);
            break;
        }
        case 15: { /* mscms: OpenColorProfileW (memory) / CloseColorProfile */
            set_ctx("img2d", seed, step, "mscms_open");
            if (!g_api.OpenColorProfileW || !g_api.CloseColorProfile) {
                diff_emit("img2d", seed, step, "mscms_open", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.icc_prof[s0]) {
                g_api.CloseColorProfile(st.icc_prof[s0]);
                st.icc_prof[s0] = NULL;
            }
            BYTE icc[132];
            build_mini_icc(icc, sizeof(icc), rng_u32(&rng, 4));
            PROFILE p;
            p.dwType = PROFILE_MEMBUFFER;
            p.pProfileData = icc;
            p.cbDataSize = sizeof(icc);
            SetLastError(0);
            HPROFILE hp = g_api.OpenColorProfileW(&p, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING);
            DWORD gle = hp ? 0 : GetLastError();
            st.icc_prof[s0] = hp;
            diff_emit("img2d", seed, step, "mscms_open", hp ? 1u : 0u, gle, hp ? "open" : "fail");
            break;
        }
        case 16: { /* prntvpt: PTOpenProvider / PTCloseProvider */
            set_ctx("img2d", seed, step, "prntvpt");
            if (!g_api.PTOpenProvider || !g_api.PTCloseProvider) {
                diff_emit("img2d", seed, step, "prntvpt", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.pt_prov) {
                g_api.PTCloseProvider(st.pt_prov);
                st.pt_prov = NULL;
            }
            const WCHAR *names[3] = { L"NonExistent_Titania_Printer_1440", L"", NULL };
            DWORD ver = rng_u32(&rng, 3); /* 0, 1, 2 */
            HANDLE hp = NULL;
            HRESULT hr = g_api.PTOpenProvider(names[rng_u32(&rng, 3)], ver, &hp);
            if (SUCCEEDED(hr) && hp) st.pt_prov = hp;
            snprintf(info, sizeof(info), "v=%lu_ok=%d", (unsigned long)ver, SUCCEEDED(hr) ? 1 : 0);
            diff_emit("img2d", seed, step, "prntvpt", (uint32_t)hr, 0, info);
            break;
        }
        case 17: { /* GDI metafile: CreateEnhMetaFileW + Rectangle + CloseEnhMetaFile + GetEnhMetaFileBits */
            set_ctx("img2d", seed, step, "gdi_emf_rec");
            if (st.emf[s0]) { DeleteEnhMetaFile(st.emf[s0]); st.emf[s0] = NULL; }
            RECT rc = { 0, 0, 1000, 1000 };
            HDC mdc = CreateEnhMetaFileW(NULL, NULL, &rc, NULL);
            UINT bits_sz = 0;
            if (mdc) {
                int x1 = (int)rng_u32(&rng, 20), y1 = (int)rng_u32(&rng, 20);
                int x2 = x1 + 10 + (int)rng_u32(&rng, 40), y2 = y1 + 10 + (int)rng_u32(&rng, 40);
                Rectangle(mdc, x1, y1, x2, y2);
                MoveToEx(mdc, x1, y1, NULL);
                LineTo(mdc, x2, y2);
                st.emf[s0] = CloseEnhMetaFile(mdc);
                if (st.emf[s0]) {
                    bits_sz = GetEnhMetaFileBits(st.emf[s0], 0, NULL);
                    if (bits_sz > 0 && bits_sz < 65536) {
                        BYTE *buf = (BYTE *)malloc(bits_sz);
                        if (buf) {
                            GetEnhMetaFileBits(st.emf[s0], bits_sz, buf);
                            free(buf);
                        }
                    }
                }
            }
            snprintf(info, sizeof(info), "ok=%d_sz=%u", st.emf[s0] != NULL, bits_sz > 0 ? 1u : 0u);
            diff_emit("img2d", seed, step, "gdi_emf_rec", st.emf[s0] ? 1u : 0u, 0, info);
            break;
        }
        case 18: { /* GDI metafile: PlayEnhMetaFile onto memory DC + DIB */
            set_ctx("img2d", seed, step, "gdi_emf_play");
            int es = s0;
            for (int k = 1; k < IMG2D_SLOTS && !st.emf[es]; k++) es = (s0 + k) % IMG2D_SLOTS;
            if (!st.emf[es]) {
                diff_emit("img2d", seed, step, "gdi_emf_play", 0, 0, "noemf");
                break;
            }
            HDC mem = CreateCompatibleDC(NULL);
            BOOL ok = FALSE;
            if (mem) {
                BITMAPINFO bmi;
                memset(&bmi, 0, sizeof(bmi));
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = 32;
                bmi.bmiHeader.biHeight = -32;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                void *bits = NULL;
                HBITMAP hbm = CreateDIBSection(mem, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
                if (hbm) {
                    HGDIOBJ old = SelectObject(mem, hbm);
                    RECT prc = { 0, 0, 32, 32 };
                    ok = PlayEnhMetaFile(mem, st.emf[es], &prc);
                    SelectObject(mem, old);
                    DeleteObject(hbm);
                }
                DeleteDC(mem);
            }
            diff_emit("img2d", seed, step, "gdi_emf_play", ok ? 1u : 0u, 0, ok ? "played" : "fail");
            break;
        }
        case 19: { /* glu: gluNewTess / gluDeleteTess */
            set_ctx("img2d", seed, step, "glu_tess");
            if (!g_api.gluNewTess || !g_api.gluDeleteTess) {
                diff_emit("img2d", seed, step, "glu_tess", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.glu_tess[s0]) {
                g_api.gluDeleteTess(st.glu_tess[s0]);
                st.glu_tess[s0] = NULL;
                diff_emit("img2d", seed, step, "glu_tess", 1u, 0, "del");
            } else {
                st.glu_tess[s0] = g_api.gluNewTess();
                diff_emit("img2d", seed, step, "glu_tess", st.glu_tess[s0] ? 1u : 0u, 0, st.glu_tess[s0] ? "new" : "fail");
            }
            break;
        }
        case 20: { /* glu: gluNewQuadric / gluDeleteQuadric */
            set_ctx("img2d", seed, step, "glu_quad");
            if (!g_api.gluNewQuadric || !g_api.gluDeleteQuadric) {
                diff_emit("img2d", seed, step, "glu_quad", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.glu_quad[s0]) {
                g_api.gluDeleteQuadric(st.glu_quad[s0]);
                st.glu_quad[s0] = NULL;
                diff_emit("img2d", seed, step, "glu_quad", 1u, 0, "del");
            } else {
                st.glu_quad[s0] = g_api.gluNewQuadric();
                diff_emit("img2d", seed, step, "glu_quad", st.glu_quad[s0] ? 1u : 0u, 0, st.glu_quad[s0] ? "new" : "fail");
            }
            break;
        }
        default: { /* gdiplus: pixel probe on live bitmap */
            set_ctx("img2d", seed, step, "gp_getpixel");
            int bs = s0;
            for (int k = 1; k < IMG2D_SLOTS && (!st.gp_bmp[bs] || st.gp_w[bs] <= 0); k++) bs = (s0 + k) % IMG2D_SLOTS;
            if (!st.gp_started || !st.gp_bmp[bs] || !g_api.GdipBitmapGetPixel || st.gp_w[bs] <= 0) {
                diff_emit("img2d", seed, step, "gp_getpixel", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            int x = (int)rng_u32(&rng, (uint32_t)st.gp_w[bs]);
            int y = (int)rng_u32(&rng, (uint32_t)st.gp_h[bs]);
            GpARGB c = 0;
            GpStatus r = g_api.GdipBitmapGetPixel(st.gp_bmp[bs], x, y, &c);
            snprintf(info, sizeof(info), "ok=%d", r == 0 ? 1 : 0);
            diff_emit("img2d", seed, step, "gp_getpixel", (uint32_t)r, 0, info);
            break;
        }
        }
    }

    img2d_cleanup(&st);
}

/* ================================================================== Pool 1: desk */

#define DESK_SLOTS 3

typedef struct {
    HWND                hwnd;
    int                 tray_added;
    int                 drag_reg;
    IFileDialog        *fdlg[DESK_SLOTS];
    DWORD               fdlg_cookie[DESK_SLOTS];
    HWND                dlgs[DESK_SLOTS];
    HMENU               menus[DESK_SLOTS];
    DWORD               dde_inst;
    HSZ                 dde_hsz[DESK_SLOTS];
    IUIAutomation      *uia;
    ITfThreadMgr       *tfm;
    TfClientId          tfm_cid;
    int                 tfm_active;
    HTHEME              theme[DESK_SLOTS];
    IPropertyStore     *pstore[DESK_SLOTS];
    IShellLinkW        *slink[DESK_SLOTS];
    IStream            *mstm[DESK_SLOTS];
} PoolDesk;

static LRESULT CALLBACK desk_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static INT_PTR CALLBACK mini_dlg_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static HDDEDATA CALLBACK mini_dde_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                     HDDEDATA hdata, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)uType; (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2;
    (void)hdata; (void)dwData1; (void)dwData2;
    return NULL;
}

/* Build a minimal in-memory DLGTEMPLATE with 1 STATIC (id=101) and 1 EDIT (id=102), hidden */
static size_t build_mini_dlg_template(BYTE *buf, size_t cap)
{
    memset(buf, 0, cap);
    BYTE *p = buf;
    DLGTEMPLATE *dt = (DLGTEMPLATE *)p;
    dt->style = WS_POPUP | WS_CAPTION; /* NOT WS_VISIBLE */
    dt->dwExtendedStyle = 0;
    dt->cdit = 2;
    dt->x = 0; dt->y = 0; dt->cx = 120; dt->cy = 60;
    p += sizeof(DLGTEMPLATE);
    /* menu (none), class (default), title ("FuzzDlg") */
    *(WORD *)p = 0; p += 2;
    *(WORD *)p = 0; p += 2;
    static const WCHAR title[] = L"FuzzDlg";
    memcpy(p, title, sizeof(title)); p += sizeof(title);

    /* Item 0: STATIC (atom 0x0082), id 101 */
    p = (BYTE *)(((uintptr_t)p + 3u) & ~(uintptr_t)3u);
    DLGITEMTEMPLATE *it0 = (DLGITEMTEMPLATE *)p;
    it0->style = WS_CHILD | WS_VISIBLE;
    it0->x = 4; it0->y = 4; it0->cx = 50; it0->cy = 12; it0->id = 101;
    p += sizeof(DLGITEMTEMPLATE);
    *(WORD *)p = 0xFFFF; p += 2;
    *(WORD *)p = 0x0082; p += 2; /* STATIC */
    *(WORD *)p = L'S'; p += 2; *(WORD *)p = 0; p += 2;
    *(WORD *)p = 0; p += 2; /* creation data = 0 */

    /* Item 1: EDIT (atom 0x0081), id 102 */
    p = (BYTE *)(((uintptr_t)p + 3u) & ~(uintptr_t)3u);
    DLGITEMTEMPLATE *it1 = (DLGITEMTEMPLATE *)p;
    it1->style = WS_CHILD | WS_VISIBLE | ES_LEFT;
    it1->x = 4; it1->y = 20; it1->cx = 80; it1->cy = 14; it1->id = 102;
    p += sizeof(DLGITEMTEMPLATE);
    *(WORD *)p = 0xFFFF; p += 2;
    *(WORD *)p = 0x0081; p += 2; /* EDIT */
    *(WORD *)p = 0; p += 2; /* empty text */
    *(WORD *)p = 0; p += 2; /* creation data = 0 */
    return (size_t)(p - buf);
}

static void desk_cleanup(PoolDesk *st)
{
    for (int i = 0; i < DESK_SLOTS; i++) {
        if (st->fdlg[i]) {
            if (st->fdlg_cookie[i]) {
                IFileDialog_Unadvise(st->fdlg[i], st->fdlg_cookie[i]);
                st->fdlg_cookie[i] = 0;
            }
            IFileDialog_Release(st->fdlg[i]);
            st->fdlg[i] = NULL;
        }
        if (st->dlgs[i])  { DestroyWindow(st->dlgs[i]); st->dlgs[i] = NULL; }
        if (st->menus[i]) { DestroyMenu(st->menus[i]); st->menus[i] = NULL; }
        if (st->dde_hsz[i] && st->dde_inst) { DdeFreeStringHandle(st->dde_inst, st->dde_hsz[i]); st->dde_hsz[i] = NULL; }
        if (st->theme[i] && g_api.CloseThemeData) { g_api.CloseThemeData(st->theme[i]); st->theme[i] = NULL; }
        if (st->pstore[i]) { IPropertyStore_Release(st->pstore[i]); st->pstore[i] = NULL; }
        if (st->slink[i])  { IShellLinkW_Release(st->slink[i]); st->slink[i] = NULL; }
        if (st->mstm[i])   { IStream_Release(st->mstm[i]); st->mstm[i] = NULL; }
    }
    if (st->dde_inst) { DdeUninitialize(st->dde_inst); st->dde_inst = 0; }
    if (st->uia) { IUIAutomation_Release(st->uia); st->uia = NULL; }
    if (st->tfm) {
        if (st->tfm_active) { ITfThreadMgr_Deactivate(st->tfm); st->tfm_active = 0; }
        ITfThreadMgr_Release(st->tfm);
        st->tfm = NULL;
    }
    if (st->hwnd) {
        if (st->tray_added) {
            NOTIFYICONDATAW nid;
            memset(&nid, 0, sizeof(nid));
            nid.cbSize = sizeof(nid);
            nid.hWnd = st->hwnd;
            nid.uID = 1440;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            st->tray_added = 0;
        }
        if (st->drag_reg && g_api.RevokeDragDrop) {
            g_api.RevokeDragDrop(st->hwnd);
            st->drag_reg = 0;
        }
        DestroyWindow(st->hwnd);
        st->hwnd = NULL;
    }
    pump_messages();
}

static void run_pool_desk_seed(uint64_t seed, int fixed_steps, ATOM cls_atom)
{
    Rng rng;
    rng_seed(&rng, 1, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (24 + (int)rng_u32(&rng, 25));

    PoolDesk st;
    memset(&st, 0, sizeof(st));

    st.hwnd = CreateWindowExW(0, (LPCWSTR)(uintptr_t)cls_atom, L"P7F5Desk",
                              WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);

    BYTE dlg_tpl[256];
    build_mini_dlg_template(dlg_tpl, sizeof(dlg_tpl));

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 18);
        int s0 = (int)rng_u32(&rng, DESK_SLOTS);
        char info[96];

        switch (op) {
        case 0: { /* comdlg32: FileOpenDialog / FileSaveDialog create + SetTitle/Options/Types/Advise (NEVER Show!) */
            set_ctx("desk", seed, step, "comdlg_itemdlg");
            if (st.fdlg[s0]) {
                if (st.fdlg_cookie[s0]) {
                    IFileDialog_Unadvise(st.fdlg[s0], st.fdlg_cookie[s0]);
                    st.fdlg_cookie[s0] = 0;
                }
                IFileDialog_Release(st.fdlg[s0]);
                st.fdlg[s0] = NULL;
            }
            int is_save = (int)rng_u32(&rng, 2);
            const CLSID *clsid = is_save ? &CLSID_FileSaveDialog : &CLSID_FileOpenDialog;
            const IID *iid = is_save ? &IID_IFileSaveDialog : &IID_IFileOpenDialog;
            HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, iid, (void **)&st.fdlg[s0]);
            DWORD opts = 0;
            if (SUCCEEDED(hr) && st.fdlg[s0]) {
                IFileDialog_SetTitle(st.fdlg[s0], is_save ? L"Save Fuzz" : L"Open Fuzz");
                IFileDialog_GetOptions(st.fdlg[s0], &opts);
                IFileDialog_SetOptions(st.fdlg[s0], opts | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM);
                IFileDialog_GetOptions(st.fdlg[s0], &opts);
                static const COMDLG_FILTERSPEC specs[2] = {
                    { L"Text Files", L"*.txt" },
                    { L"All Files",  L"*.*" }
                };
                IFileDialog_SetFileTypes(st.fdlg[s0], 2, specs);
                IFileDialogEvents *ev = create_mini_fde();
                if (ev) {
                    DWORD ck = 0;
                    if (SUCCEEDED(IFileDialog_Advise(st.fdlg[s0], ev, &ck)))
                        st.fdlg_cookie[s0] = ck;
                    IFileDialogEvents_Release(ev);
                }
            }
            snprintf(info, sizeof(info), "%s_adv=%d", is_save ? "save" : "open", st.fdlg_cookie[s0] != 0);
            diff_emit("desk", seed, step, "comdlg_itemdlg", (uint32_t)hr, 0, info);
            break;
        }
        case 1: { /* comdlg32: GetOpenFileNameW invalid lStructSize + CommDlgExtendedError */
            set_ctx("desk", seed, step, "comdlg_badsize");
            if (!g_api.GetOpenFileNameW || !g_api.CommDlgExtendedError) {
                diff_emit("desk", seed, step, "comdlg_badsize", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            OPENFILENAMEW ofn;
            memset(&ofn, 0, sizeof(ofn));
            static const DWORD bad_sizes[4] = { 0, 1, 16, 0xFFFF };
            ofn.lStructSize = bad_sizes[rng_u32(&rng, 4)];
            BOOL ok = g_api.GetOpenFileNameW(&ofn);
            DWORD cderr = g_api.CommDlgExtendedError();
            CHECK(!ok, "GetOpenFileNameW with invalid lStructSize=%lu must fail", (unsigned long)ofn.lStructSize);
            snprintf(info, sizeof(info), "cderr=0x%lx", (unsigned long)cderr);
            diff_emit("desk", seed, step, "comdlg_badsize", ok ? 1u : 0u, (uint32_t)cderr, info);
            break;
        }
        case 2: { /* dialog: CreateDialogIndirectParamW + GetDlgItem + SetDlgItemTextW + DestroyWindow */
            set_ctx("desk", seed, step, "dialog_indirect");
            if (st.dlgs[s0]) {
                HWND hEd = GetDlgItem(st.dlgs[s0], 102);
                WCHAR txt[32];
                _snwprintf(txt, 32, L"V_%u", rng_u32(&rng, 1000));
                BOOL ok = SetDlgItemTextW(st.dlgs[s0], 102, txt);
                WCHAR got[32] = { 0 };
                UINT n = GetDlgItemTextW(st.dlgs[s0], 102, got, 32);
                int match = (ok && n > 0 && wcscmp(txt, got) == 0);
                if (rng_u32(&rng, 2) == 0) {
                    DestroyWindow(st.dlgs[s0]);
                    st.dlgs[s0] = NULL;
                }
                snprintf(info, sizeof(info), "ed=%d_m=%d_alive=%d", hEd != NULL, match, st.dlgs[s0] != NULL);
                diff_emit("desk", seed, step, "dialog_indirect", match ? 1u : 0u, 0, info);
            } else {
                st.dlgs[s0] = CreateDialogIndirectParamW(GetModuleHandleW(NULL),
                                                         (LPCDLGTEMPLATEW)dlg_tpl,
                                                         st.hwnd, mini_dlg_proc, 0);
                HWND hSt = st.dlgs[s0] ? GetDlgItem(st.dlgs[s0], 101) : NULL;
                snprintf(info, sizeof(info), "created=%d_st=%d", st.dlgs[s0] != NULL, hSt != NULL);
                diff_emit("desk", seed, step, "dialog_indirect", st.dlgs[s0] ? 1u : 0u, 0, info);
            }
            break;
        }
        case 3: { /* menu: CreateMenu/CreatePopupMenu + Append/Insert/GetInfo/SetMenuInfo/Enable/Destroy */
            set_ctx("desk", seed, step, "menu_ops");
            if (!st.menus[s0]) {
                st.menus[s0] = (rng_u32(&rng, 2) == 0) ? CreateMenu() : CreatePopupMenu();
            }
            BOOL ok = FALSE;
            int cnt = 0;
            if (st.menus[s0]) {
                UINT id = 2000u + rng_u32(&rng, 16);
                ok = AppendMenuW(st.menus[s0], MF_STRING, id, L"ItemA");
                MENUITEMINFOW mii;
                memset(&mii, 0, sizeof(mii));
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
                mii.wID = id + 100;
                mii.fState = MFS_ENABLED;
                mii.dwTypeData = (LPWSTR)L"ItemB";
                InsertMenuItemW(st.menus[s0], 0, TRUE, &mii);

                WCHAR buf[32] = { 0 };
                MENUITEMINFOW gm;
                memset(&gm, 0, sizeof(gm));
                gm.cbSize = sizeof(gm);
                gm.fMask = MIIM_STRING | MIIM_STATE | MIIM_ID;
                gm.dwTypeData = buf;
                gm.cch = 32;
                GetMenuItemInfoW(st.menus[s0], 0, TRUE, &gm);

                MENUINFO mi;
                memset(&mi, 0, sizeof(mi));
                mi.cbSize = sizeof(mi);
                mi.fMask = MIM_MAXHEIGHT;
                mi.cyMax = 128 + rng_u32(&rng, 64);
                SetMenuInfo(st.menus[s0], &mi);

                EnableMenuItem(st.menus[s0], 0, MF_BYPOSITION | (rng_u32(&rng, 2) ? MF_GRAYED : MF_ENABLED));
                cnt = GetMenuItemCount(st.menus[s0]);
                if (cnt > 8 || rng_u32(&rng, 4) == 0) {
                    DestroyMenu(st.menus[s0]);
                    st.menus[s0] = NULL;
                }
            }
            snprintf(info, sizeof(info), "ok=%d_cnt=%d_alive=%d", ok ? 1 : 0, cnt, st.menus[s0] != NULL);
            diff_emit("desk", seed, step, "menu_ops", ok ? 1u : 0u, 0, info);
            break;
        }
        case 4: { /* nonclient: AdjustWindowRectEx + GetSystemMetrics */
            set_ctx("desk", seed, step, "nonclient");
            RECT rc = { 0, 0, 100 + (LONG)rng_u32(&rng, 300), 80 + (LONG)rng_u32(&rng, 200) };
            DWORD style = (rng_u32(&rng, 2) == 0) ? WS_OVERLAPPEDWINDOW : (WS_POPUP | WS_BORDER);
            BOOL has_menu = (rng_u32(&rng, 2) != 0);
            BOOL ok = AdjustWindowRectEx(&rc, style, has_menu, WS_EX_CLIENTEDGE);
            int cx = GetSystemMetrics(SM_CXBORDER);
            int cy = GetSystemMetrics(SM_CYCAPTION);
            snprintf(info, sizeof(info), "ok=%d_grew=%d_m=%d", ok ? 1 : 0,
                     (rc.right - rc.left >= 100 && rc.bottom - rc.top >= 80) ? 1 : 0, (cx >= 0 && cy >= 0) ? 1 : 0);
            diff_emit("desk", seed, step, "nonclient", ok ? 1u : 0u, 0, info);
            break;
        }
        case 5: { /* dde: DdeInitializeW(CLIENTONLY) / CreateStringHandle / QueryString / Free / Uninit */
            set_ctx("desk", seed, step, "dde_client");
            UINT r = DMLERR_NO_ERROR;
            if (!st.dde_inst) {
                r = DdeInitializeW(&st.dde_inst, mini_dde_cb, APPCMD_CLIENTONLY, 0);
            }
            int qmatch = 0;
            if (st.dde_inst) {
                if (st.dde_hsz[s0]) {
                    DdeFreeStringHandle(st.dde_inst, st.dde_hsz[s0]);
                    st.dde_hsz[s0] = NULL;
                }
                WCHAR sbuf[32];
                _snwprintf(sbuf, 32, L"DDE_STR_%u", rng_u32(&rng, 100));
                st.dde_hsz[s0] = DdeCreateStringHandleW(st.dde_inst, sbuf, CP_WINUNICODE);
                if (st.dde_hsz[s0]) {
                    WCHAR out[32] = { 0 };
                    DWORD n = DdeQueryStringW(st.dde_inst, st.dde_hsz[s0], out, 32, CP_WINUNICODE);
                    qmatch = (n > 0 && wcscmp(sbuf, out) == 0);
                }
                if (rng_u32(&rng, 5) == 0) {
                    for (int i = 0; i < DESK_SLOTS; i++) {
                        if (st.dde_hsz[i]) { DdeFreeStringHandle(st.dde_inst, st.dde_hsz[i]); st.dde_hsz[i] = NULL; }
                    }
                    DdeUninitialize(st.dde_inst);
                    st.dde_inst = 0;
                }
            }
            snprintf(info, sizeof(info), "m=%d_alive=%d", qmatch, st.dde_inst != 0);
            diff_emit("desk", seed, step, "dde_client", (uint32_t)r, 0, info);
            break;
        }
        case 6: { /* trayicon: Shell_NotifyIconW NIM_ADD / NIM_MODIFY / NIM_DELETE */
            set_ctx("desk", seed, step, "trayicon");
            if (!st.hwnd) { diff_emit("desk", seed, step, "trayicon", 0, 0, "nownd"); break; }
            NOTIFYICONDATAW nid;
            memset(&nid, 0, sizeof(nid));
            nid.cbSize = sizeof(nid);
            nid.hWnd = st.hwnd;
            nid.uID = 1440;
            nid.uFlags = NIF_TIP;
            _snwprintf(nid.szTip, 64, L"Tip_%u", rng_u32(&rng, 100));
            BOOL ok = FALSE;
            const char *act = "none";
            uint32_t mode = rng_u32(&rng, 3);
            if (!st.tray_added && mode == 0) {
                ok = Shell_NotifyIconW(NIM_ADD, &nid);
                if (ok) st.tray_added = 1;
                act = "add";
            } else if (mode == 1) {
                ok = Shell_NotifyIconW(NIM_MODIFY, &nid);
                act = "mod";
            } else {
                ok = Shell_NotifyIconW(NIM_DELETE, &nid);
                st.tray_added = 0;
                act = "del";
            }
            snprintf(info, sizeof(info), "%s_ok=%d", act, ok ? 1 : 0);
            diff_emit("desk", seed, step, "trayicon", ok ? 1u : 0u, 0, info);
            break;
        }
        case 7: { /* oledrag: RegisterDragDrop / RevokeDragDrop */
            set_ctx("desk", seed, step, "oledrag");
            if (!st.hwnd || !g_api.RegisterDragDrop || !g_api.RevokeDragDrop) {
                diff_emit("desk", seed, step, "oledrag", 0xFFFFFFFFu, 0, "skip");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.drag_reg) {
                IDropTarget *dt = create_mini_drop_target();
                if (dt) {
                    hr = g_api.RegisterDragDrop(st.hwnd, dt);
                    if (SUCCEEDED(hr)) st.drag_reg = 1;
                    IDropTarget_Release(dt);
                }
            } else {
                hr = g_api.RevokeDragDrop(st.hwnd);
                if (SUCCEEDED(hr)) st.drag_reg = 0;
            }
            snprintf(info, sizeof(info), "reg=%d", st.drag_reg);
            diff_emit("desk", seed, step, "oledrag", (uint32_t)hr, 0, info);
            break;
        }
        case 8: { /* uiautomation: CLSID_CUIAutomation + CreateTrueCondition / CreatePropertyCondition / GetRootElement */
            set_ctx("desk", seed, step, "uia_ops");
            HRESULT hr = S_OK;
            if (!st.uia) {
                hr = CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IUIAutomation, (void **)&st.uia);
            }
            int sub = (int)rng_u32(&rng, 3);
            HRESULT hr2 = S_OK;
            if (st.uia) {
                if (sub == 0) {
                    IUIAutomationCondition *c = NULL;
                    hr2 = IUIAutomation_CreateTrueCondition(st.uia, &c);
                    if (SUCCEEDED(hr2) && c) IUIAutomationCondition_Release(c);
                } else if (sub == 1) {
                    VARIANT v;
                    VariantInit(&v);
                    v.vt = VT_I4;
                    v.lVal = 50000 + (LONG)rng_u32(&rng, 10);
                    IUIAutomationCondition *c = NULL;
                    hr2 = IUIAutomation_CreatePropertyCondition(st.uia, UIA_ControlTypePropertyId, v, &c);
                    if (SUCCEEDED(hr2) && c) IUIAutomationCondition_Release(c);
                } else {
                    IUIAutomationElement *root = NULL;
                    hr2 = IUIAutomation_GetRootElement(st.uia, &root);
                    if (SUCCEEDED(hr2) && root) IUIAutomationElement_Release(root);
                }
            }
            snprintf(info, sizeof(info), "sub=%d_ok=%d", sub, SUCCEEDED(hr2) ? 1 : 0);
            diff_emit("desk", seed, step, "uia_ops", (uint32_t)(SUCCEEDED(hr) ? hr2 : hr), 0, info);
            break;
        }
        case 9: { /* msctf: TF_CreateThreadMgr + Activate / Deactivate / Release */
            set_ctx("desk", seed, step, "msctf_tm");
            if (!g_api.TF_CreateThreadMgr) {
                diff_emit("desk", seed, step, "msctf_tm", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.tfm) {
                hr = g_api.TF_CreateThreadMgr(&st.tfm);
            }
            if (st.tfm) {
                if (!st.tfm_active) {
                    hr = ITfThreadMgr_Activate(st.tfm, &st.tfm_cid);
                    if (SUCCEEDED(hr)) st.tfm_active = 1;
                } else {
                    hr = ITfThreadMgr_Deactivate(st.tfm);
                    st.tfm_active = 0;
                    if (rng_u32(&rng, 2) == 0) {
                        ITfThreadMgr_Release(st.tfm);
                        st.tfm = NULL;
                    }
                }
            }
            snprintf(info, sizeof(info), "act=%d_alive=%d", st.tfm_active, st.tfm != NULL);
            diff_emit("desk", seed, step, "msctf_tm", (uint32_t)hr, 0, info);
            break;
        }
        case 10: { /* uxtheme: OpenThemeData / IsThemeActive / CloseThemeData */
            set_ctx("desk", seed, step, "uxtheme");
            if (!g_api.OpenThemeData || !g_api.IsThemeActive || !g_api.CloseThemeData) {
                diff_emit("desk", seed, step, "uxtheme", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            BOOL active = g_api.IsThemeActive();
            if (st.theme[s0]) {
                g_api.CloseThemeData(st.theme[s0]);
                st.theme[s0] = NULL;
            }
            static const WCHAR *cls[3] = { L"BUTTON", L"EDIT", L"SCROLLBAR" };
            st.theme[s0] = g_api.OpenThemeData(st.hwnd, cls[rng_u32(&rng, 3)]);
            snprintf(info, sizeof(info), "act=%d_open=%d", active ? 1 : 0, st.theme[s0] != NULL);
            diff_emit("desk", seed, step, "uxtheme", st.theme[s0] ? 1u : 0u, 0, info);
            break;
        }
        case 11: { /* dwmapi: DwmIsCompositionEnabled / DwmGetWindowAttribute / DwmSetWindowAttribute */
            set_ctx("desk", seed, step, "dwmapi");
            if (!g_api.DwmIsCompositionEnabled || !g_api.DwmGetWindowAttribute || !g_api.DwmSetWindowAttribute) {
                diff_emit("desk", seed, step, "dwmapi", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            BOOL enabled = FALSE;
            HRESULT hr = g_api.DwmIsCompositionEnabled(&enabled);
            HRESULT hr2 = S_OK;
            if (st.hwnd) {
                if (rng_u32(&rng, 2) == 0) {
                    RECT fbounds = { 0 };
                    hr2 = g_api.DwmGetWindowAttribute(st.hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &fbounds, sizeof(fbounds));
                } else {
                    BOOL val = (rng_u32(&rng, 2) != 0);
                    hr2 = g_api.DwmSetWindowAttribute(st.hwnd, DWMWA_TRANSITIONS_FORCEDISABLED, &val, sizeof(val));
                }
            }
            snprintf(info, sizeof(info), "en=%d_a=%d", enabled ? 1 : 0, SUCCEEDED(hr2) ? 1 : 0);
            diff_emit("desk", seed, step, "dwmapi", (uint32_t)hr, 0, info);
            break;
        }
        case 12: { /* wintab32: safe dynamic load probe */
            set_ctx("desk", seed, step, "wintab32");
            if (!g_api.m_wintab32 || !g_api.WTInfoW) {
                diff_emit("desk", seed, step, "wintab32", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            WCHAR idbuf[64] = { 0 };
            /* WTI_INTERFACE = 1, IFC_WINTABID = 1 */
            UINT n = g_api.WTInfoW(1, 1, idbuf);
            snprintf(info, sizeof(info), "n=%u", n > 0 ? 1u : 0u);
            diff_emit("desk", seed, step, "wintab32", n > 0 ? 1u : 0u, 0, info);
            break;
        }
        case 13: { /* propsys: PSCreateMemoryPropertyStore + SetValue/GetValue/GetCount/Commit */
            set_ctx("desk", seed, step, "propsys_store");
            if (!g_api.PSCreateMemoryPropertyStore) {
                diff_emit("desk", seed, step, "propsys_store", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.pstore[s0]) {
                hr = g_api.PSCreateMemoryPropertyStore(&kIID_IPropertyStore, (void **)&st.pstore[s0]);
            }
            DWORD cnt = 0;
            int match = 0;
            if (st.pstore[s0]) {
                PROPERTYKEY pk;
                pk.fmtid = kIID_IPropertyStore;
                pk.pid = 2u + rng_u32(&rng, 8);
                PROPVARIANT pv, out;
                PropVariantInit(&pv);
                PropVariantInit(&out);
                pv.vt = VT_UI4;
                pv.ulVal = 0x100u + rng_u32(&rng, 500);
                hr = IPropertyStore_SetValue(st.pstore[s0], &pk, &pv);
                if (SUCCEEDED(hr) && SUCCEEDED(IPropertyStore_GetValue(st.pstore[s0], &pk, &out))) {
                    match = (out.vt == VT_UI4 && out.ulVal == pv.ulVal);
                    PropVariantClear(&out);
                }
                IPropertyStore_GetCount(st.pstore[s0], &cnt);
                IPropertyStore_Commit(st.pstore[s0]);
            }
            snprintf(info, sizeof(info), "m=%d_c=%lu", match, (unsigned long)cnt);
            diff_emit("desk", seed, step, "propsys_store", (uint32_t)hr, 0, info);
            break;
        }
        case 14: { /* shelllink: CLSID_ShellLink SetPath/GetPath/SetArguments/SetDescription */
            set_ctx("desk", seed, step, "shelllink");
            HRESULT hr = S_OK;
            if (!st.slink[s0]) {
                hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IShellLinkW, (void **)&st.slink[s0]);
            }
            int ok_desc = 0;
            if (st.slink[s0]) {
                WCHAR pbuf[MAX_PATH], gbuf[MAX_PATH] = { 0 };
                _snwprintf(pbuf, MAX_PATH, L"C:\\Windows\\notepad.exe");
                hr = IShellLinkW_SetPath(st.slink[s0], pbuf);
                IShellLinkW_GetPath(st.slink[s0], gbuf, MAX_PATH, NULL, SLGP_RAWPATH);
                WCHAR args[32], desc[32], gdesc[32] = { 0 };
                _snwprintf(args, 32, L"/arg%u", rng_u32(&rng, 50));
                _snwprintf(desc, 32, L"Desc_%u", rng_u32(&rng, 50));
                IShellLinkW_SetArguments(st.slink[s0], args);
                IShellLinkW_SetDescription(st.slink[s0], desc);
                if (SUCCEEDED(IShellLinkW_GetDescription(st.slink[s0], gdesc, 32)))
                    ok_desc = (wcscmp(desc, gdesc) == 0);
            }
            snprintf(info, sizeof(info), "desc=%d", ok_desc);
            diff_emit("desk", seed, step, "shelllink", (uint32_t)hr, 0, info);
            break;
        }
        case 15: { /* shlwapi: PathCanonicalizeW / UrlCanonicalizeW / UrlCombineW */
            set_ctx("desk", seed, step, "shlwapi_path_url");
            static const WCHAR *paths[3] = {
                L"C:\\a\\b\\..\\c\\.\\file.txt",
                L"C:\\dir1\\dir2\\..\\..\\root.dat",
                L"a\\b\\..\\c"
            };
            WCHAR outp[MAX_PATH] = { 0 };
            BOOL pok = PathCanonicalizeW(outp, paths[rng_u32(&rng, 3)]);

            static const WCHAR *urls[3] = {
                L"http://example.com/a/b/../c/./page.html",
                L"https://host.local/x/y/../../z?q=1",
                L"file:///C:/dir/../test.bin"
            };
            WCHAR uout[256] = { 0 };
            DWORD ulen = 256;
            HRESULT uhr = UrlCanonicalizeW(urls[rng_u32(&rng, 3)], uout, &ulen, 0);

            WCHAR cout[256] = { 0 };
            DWORD clen = 256;
            HRESULT chr = UrlCombineW(L"https://example.com/base/dir/", L"../rel/item.json", cout, &clen, 0);
            snprintf(info, sizeof(info), "p=%d_u=%d_c=%d", pok ? 1 : 0, SUCCEEDED(uhr) ? 1 : 0, SUCCEEDED(chr) ? 1 : 0);
            diff_emit("desk", seed, step, "shlwapi_path_url", (uint32_t)chr, 0, info);
            break;
        }
        case 16: { /* shlwapi: SHCreateMemStream Write / Seek / Read / Release */
            set_ctx("desk", seed, step, "shlwapi_memstm");
            if (!st.mstm[s0]) {
                BYTE init_b[16];
                for (int i = 0; i < 16; i++) init_b[i] = (BYTE)((seed + (uint64_t)i * 5) & 0xFF);
                st.mstm[s0] = SHCreateMemStream(init_b, sizeof(init_b));
            }
            HRESULT hr = E_FAIL;
            uint32_t crc = 0;
            if (st.mstm[s0]) {
                BYTE wr[12];
                for (int i = 0; i < 12; i++) wr[i] = (BYTE)((step * 11 + i) & 0xFF);
                ULONG nw = 0, nr = 0;
                hr = IStream_Write(st.mstm[s0], wr, sizeof(wr), &nw);
                LARGE_INTEGER z = { { 0, 0 } };
                IStream_Seek(st.mstm[s0], z, STREAM_SEEK_SET, NULL);
                BYTE rd[16] = { 0 };
                IStream_Read(st.mstm[s0], rd, sizeof(rd), &nr);
                crc = crc32_buf(rd, nr);
                if (rng_u32(&rng, 3) == 0) {
                    IStream_Release(st.mstm[s0]);
                    st.mstm[s0] = NULL;
                }
            }
            snprintf(info, sizeof(info), "crc=%08x_alive=%d", crc, st.mstm[s0] != NULL);
            diff_emit("desk", seed, step, "shlwapi_memstm", (uint32_t)hr, 0, info);
            break;
        }
        default: { /* pump messages & churn random COM slot */
            set_ctx("desk", seed, step, "desk_churn");
            pump_messages();
            if (st.pstore[s0]) { IPropertyStore_Release(st.pstore[s0]); st.pstore[s0] = NULL; }
            if (st.slink[s0])  { IShellLinkW_Release(st.slink[s0]); st.slink[s0] = NULL; }
            diff_emit("desk", seed, step, "desk_churn", 0, 0, "pumped");
            break;
        }
        }
    }

    desk_cleanup(&st);
}

/* ================================================================== Pool 2: vidleg */

#define VID_SLOTS 3

typedef struct {
    IWMProfileManager *wm_pm;
    IWMSyncReader     *wm_sr[VID_SLOTS];
    IWMWriter         *wm_wr[VID_SLOTS];
    int                avi_init_depth;
    HMMIO              mmio[VID_SLOTS];
    BYTE              *mmio_buf[VID_SLOTS];
    HIC                hic[VID_SLOTS];
    HDRAWDIB           hdd[VID_SLOTS];
    IAMTimelineC      *tl[VID_SLOTS];
    DMO_MEDIA_TYPE     dmo_mt[VID_SLOTS];
    int                dmo_mt_init[VID_SLOTS];
} PoolVidleg;

static void vidleg_cleanup(PoolVidleg *st)
{
    if (st->wm_pm) { IWMProfileManager_Release(st->wm_pm); st->wm_pm = NULL; }
    for (int i = 0; i < VID_SLOTS; i++) {
        if (st->wm_sr[i]) { IWMSyncReader_Release(st->wm_sr[i]); st->wm_sr[i] = NULL; }
        if (st->wm_wr[i]) { IWMWriter_Release(st->wm_wr[i]); st->wm_wr[i] = NULL; }
        if (st->mmio[i])  { mmioClose(st->mmio[i], 0); st->mmio[i] = NULL; }
        if (st->mmio_buf[i]) { free(st->mmio_buf[i]); st->mmio_buf[i] = NULL; }
        if (st->hic[i] && g_api.ICClose) { g_api.ICClose(st->hic[i]); st->hic[i] = NULL; }
        if (st->hdd[i] && g_api.DrawDibClose) { g_api.DrawDibClose(st->hdd[i]); st->hdd[i] = NULL; }
        if (st->tl[i]) { st->tl[i]->v->Release(st->tl[i]); st->tl[i] = NULL; }
        if (st->dmo_mt_init[i] && g_api.MoFreeMediaType) {
            g_api.MoFreeMediaType(&st->dmo_mt[i]);
            st->dmo_mt_init[i] = 0;
        }
    }
    while (st->avi_init_depth > 0 && g_api.AVIFileExit) {
        g_api.AVIFileExit();
        st->avi_init_depth--;
    }
}

static void run_pool_vidleg_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 2, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (24 + (int)rng_u32(&rng, 25));

    PoolVidleg st;
    memset(&st, 0, sizeof(st));

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 12);
        int s0 = (int)rng_u32(&rng, VID_SLOTS);
        int s1 = (int)rng_u32(&rng, VID_SLOTS);
        char info[96];

        switch (op) {
        case 0: { /* wmvcore: WMCreateProfileManager GetSystemProfileCount + LoadSystemProfile */
            set_ctx("vidleg", seed, step, "wmv_profmgr");
            if (!g_api.WMCreateProfileManager) {
                diff_emit("vidleg", seed, step, "wmv_profmgr", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            HRESULT hr = S_OK;
            if (!st.wm_pm) hr = g_api.WMCreateProfileManager(&st.wm_pm);
            DWORD cnt = 0;
            HRESULT lhr = E_FAIL;
            if (st.wm_pm) {
                hr = IWMProfileManager_GetSystemProfileCount(st.wm_pm, &cnt);
                DWORD idx = (cnt > 0 && rng_u32(&rng, 3) != 0) ? (rng_u32(&rng, cnt)) : (cnt + 50u);
                IWMProfile *prof = NULL;
                lhr = IWMProfileManager_LoadSystemProfile(st.wm_pm, idx, &prof);
                if (SUCCEEDED(lhr) && prof) IWMProfile_Release(prof);
            }
            snprintf(info, sizeof(info), "has=%d_load=%d", cnt > 0 ? 1 : 0, SUCCEEDED(lhr) ? 1 : 0);
            diff_emit("vidleg", seed, step, "wmv_profmgr", (uint32_t)hr, 0, info);
            break;
        }
        case 1: { /* wmvcore: WMCreateSyncReader create / QI / Release */
            set_ctx("vidleg", seed, step, "wmv_syncreader");
            if (!g_api.WMCreateSyncReader) {
                diff_emit("vidleg", seed, step, "wmv_syncreader", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.wm_sr[s0]) { IWMSyncReader_Release(st.wm_sr[s0]); st.wm_sr[s0] = NULL; }
            HRESULT hr = g_api.WMCreateSyncReader(NULL, 0, &st.wm_sr[s0]);
            int q1 = 0, q2 = 0, qbad = 0;
            if (SUCCEEDED(hr) && st.wm_sr[s0]) {
                void *p = NULL;
                if (SUCCEEDED(IWMSyncReader_QueryInterface(st.wm_sr[s0], &kIID_IWMSyncReader, &p)) && p) {
                    q1 = 1; IUnknown_Release((IUnknown *)p);
                }
                p = NULL;
                if (SUCCEEDED(IWMSyncReader_QueryInterface(st.wm_sr[s0], &kIID_IWMHeaderInfo, &p)) && p) {
                    q2 = 1; IUnknown_Release((IUnknown *)p);
                }
                p = NULL;
                qbad = FAILED(IWMSyncReader_QueryInterface(st.wm_sr[s0], &kIID_UnknownDummy, &p)) ? 1 : 0;
                if (p) IUnknown_Release((IUnknown *)p);
            }
            snprintf(info, sizeof(info), "q=%d%d%d", q1, q2, qbad);
            diff_emit("vidleg", seed, step, "wmv_syncreader", (uint32_t)hr, 0, info);
            break;
        }
        case 2: { /* wmvcore: WMCreateWriter create / QI / Release */
            set_ctx("vidleg", seed, step, "wmv_writer");
            if (!g_api.WMCreateWriter) {
                diff_emit("vidleg", seed, step, "wmv_writer", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.wm_wr[s0]) { IWMWriter_Release(st.wm_wr[s0]); st.wm_wr[s0] = NULL; }
            HRESULT hr = g_api.WMCreateWriter(NULL, &st.wm_wr[s0]);
            int q1 = 0, q2 = 0, qbad = 0;
            if (SUCCEEDED(hr) && st.wm_wr[s0]) {
                void *p = NULL;
                if (SUCCEEDED(IWMWriter_QueryInterface(st.wm_wr[s0], &kIID_IWMWriter, &p)) && p) {
                    q1 = 1; IUnknown_Release((IUnknown *)p);
                }
                p = NULL;
                if (SUCCEEDED(IWMWriter_QueryInterface(st.wm_wr[s0], &kIID_IWMWriterAdv, &p)) && p) {
                    q2 = 1; IUnknown_Release((IUnknown *)p);
                }
                p = NULL;
                qbad = FAILED(IWMWriter_QueryInterface(st.wm_wr[s0], &kIID_UnknownDummy, &p)) ? 1 : 0;
                if (p) IUnknown_Release((IUnknown *)p);
            }
            snprintf(info, sizeof(info), "q=%d%d%d", q1, q2, qbad);
            diff_emit("vidleg", seed, step, "wmv_writer", (uint32_t)hr, 0, info);
            break;
        }
        case 3: { /* avifil32: AVIFileInit / AVIFileExit balanced lifecycle */
            set_ctx("vidleg", seed, step, "avifile_init");
            if (!g_api.AVIFileInit || !g_api.AVIFileExit) {
                diff_emit("vidleg", seed, step, "avifile_init", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.avi_init_depth == 0 || (st.avi_init_depth < 3 && rng_u32(&rng, 2) == 0)) {
                g_api.AVIFileInit();
                st.avi_init_depth++;
            } else {
                g_api.AVIFileExit();
                st.avi_init_depth--;
            }
            snprintf(info, sizeof(info), "depth=%d", st.avi_init_depth);
            diff_emit("vidleg", seed, step, "avifile_init", (uint32_t)st.avi_init_depth, 0, info);
            break;
        }
        case 4: { /* mmio: FOURCC_MEM open + CreateChunk(RIFF) + subchunk + Write + Ascend + Seek + Descend + Read */
            set_ctx("vidleg", seed, step, "mmio_riff");
            if (st.mmio[s0]) { mmioClose(st.mmio[s0], 0); st.mmio[s0] = NULL; }
            if (st.mmio_buf[s0]) { free(st.mmio_buf[s0]); st.mmio_buf[s0] = NULL; }
            st.mmio_buf[s0] = (BYTE *)calloc(1, 2048);
            MMIOINFO mi;
            memset(&mi, 0, sizeof(mi));
            mi.fccIOProc = FOURCC_MEM;
            mi.pchBuffer = (HPSTR)st.mmio_buf[s0];
            mi.cchBuffer = 2048;
            st.mmio[s0] = mmioOpenW(NULL, &mi, MMIO_READWRITE);
            int verified = 0;
            if (st.mmio[s0]) {
                MMCKINFO riff, sub;
                memset(&riff, 0, sizeof(riff));
                riff.fccType = mmioFOURCC('A', 'V', 'I', ' ');
                MMRESULT r1 = mmioCreateChunk(st.mmio[s0], &riff, MMIO_CREATERIFF);
                memset(&sub, 0, sizeof(sub));
                sub.ckid = mmioFOURCC('d', 'a', 't', 'a');
                MMRESULT r2 = mmioCreateChunk(st.mmio[s0], &sub, 0);
                BYTE payload[24];
                int plen = 8 + (int)rng_u32(&rng, 17);
                for (int i = 0; i < plen; i++) payload[i] = (BYTE)((seed + (uint64_t)step * 3 + (uint64_t)i) & 0xFF);
                LONG nw = mmioWrite(st.mmio[s0], (const char *)payload, plen);
                MMRESULT r3 = mmioAscend(st.mmio[s0], &sub, 0);
                MMRESULT r4 = mmioAscend(st.mmio[s0], &riff, 0);
                LONG sp = mmioSeek(st.mmio[s0], 0, SEEK_SET);

                MMCKINFO driff, dsub;
                memset(&driff, 0, sizeof(driff));
                driff.fccType = mmioFOURCC('A', 'V', 'I', ' ');
                MMRESULT d1 = mmioDescend(st.mmio[s0], &driff, NULL, MMIO_FINDRIFF);
                memset(&dsub, 0, sizeof(dsub));
                dsub.ckid = mmioFOURCC('d', 'a', 't', 'a');
                MMRESULT d2 = mmioDescend(st.mmio[s0], &dsub, &driff, MMIO_FINDCHUNK);
                BYTE rdbuf[24] = { 0 };
                LONG nr = mmioRead(st.mmio[s0], (HPSTR)rdbuf, plen);
                verified = (r1 == 0 && r2 == 0 && nw == plen && r3 == 0 && r4 == 0 &&
                            sp == 0 && d1 == 0 && d2 == 0 && nr == plen &&
                            memcmp(payload, rdbuf, (size_t)plen) == 0);
                CHECK(verified, "mmio memory RIFF roundtrip failed (r=%u,%u,%u,%u d=%u,%u nw=%ld nr=%ld)",
                      r1, r2, r3, r4, d1, d2, nw, nr);
            }
            snprintf(info, sizeof(info), "v=%d", verified);
            diff_emit("vidleg", seed, step, "mmio_riff", verified ? 1u : 0u, 0, info);
            break;
        }
        case 5: { /* mmio: close slot */
            set_ctx("vidleg", seed, step, "mmio_close");
            MMRESULT r = 0;
            if (st.mmio[s0]) {
                r = mmioClose(st.mmio[s0], 0);
                st.mmio[s0] = NULL;
                free(st.mmio_buf[s0]);
                st.mmio_buf[s0] = NULL;
            }
            diff_emit("vidleg", seed, step, "mmio_close", (uint32_t)r, 0, "closed");
            break;
        }
        case 6: { /* msvfw32: ICInfo enum */
            set_ctx("vidleg", seed, step, "vfw_icinfo");
            if (!g_api.ICInfo) {
                diff_emit("vidleg", seed, step, "vfw_icinfo", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            ICINFO ii;
            memset(&ii, 0, sizeof(ii));
            ii.dwSize = sizeof(ii);
            DWORD fcc = (rng_u32(&rng, 2) == 0) ? ICTYPE_VIDEO : 0u;
            DWORD idx = rng_u32(&rng, 6);
            BOOL ok = g_api.ICInfo(fcc, idx, &ii);
            snprintf(info, sizeof(info), "idx=%lu_ok=%d", (unsigned long)idx, ok ? 1 : 0);
            diff_emit("vidleg", seed, step, "vfw_icinfo", ok ? 1u : 0u, 0, info);
            break;
        }
        case 7: { /* msvfw32: ICOpen / ICClose on invalid/valid fccType */
            set_ctx("vidleg", seed, step, "vfw_icopen");
            if (!g_api.ICOpen || !g_api.ICClose) {
                diff_emit("vidleg", seed, step, "vfw_icopen", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.hic[s0]) { g_api.ICClose(st.hic[s0]); st.hic[s0] = NULL; }
            DWORD fcc_type = (rng_u32(&rng, 2) == 0) ? ICTYPE_VIDEO : mmioFOURCC('b', 'a', 'd', '!');
            DWORD handlers[4] = {
                mmioFOURCC('M', 'R', 'L', 'E'),
                mmioFOURCC('M', 'S', 'V', 'C'),
                mmioFOURCC('I', '4', '2', '0'),
                mmioFOURCC('Z', 'Z', 'Z', 'Z')
            };
            DWORD hdl = handlers[rng_u32(&rng, 4)];
            st.hic[s0] = g_api.ICOpen(fcc_type, hdl, ICMODE_DECOMPRESS);
            snprintf(info, sizeof(info), "open=%d", st.hic[s0] != NULL);
            diff_emit("vidleg", seed, step, "vfw_icopen", st.hic[s0] ? 1u : 0u, 0, info);
            break;
        }
        case 8: { /* msvfw32: DrawDibOpen / DrawDibClose */
            set_ctx("vidleg", seed, step, "vfw_drawdib");
            if (!g_api.DrawDibOpen || !g_api.DrawDibClose) {
                diff_emit("vidleg", seed, step, "vfw_drawdib", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.hdd[s0]) {
                BOOL ok = g_api.DrawDibClose(st.hdd[s0]);
                st.hdd[s0] = NULL;
                diff_emit("vidleg", seed, step, "vfw_drawdib", ok ? 1u : 0u, 0, "close");
            } else {
                st.hdd[s0] = g_api.DrawDibOpen();
                diff_emit("vidleg", seed, step, "vfw_drawdib", st.hdd[s0] ? 1u : 0u, 0, st.hdd[s0] ? "open" : "fail");
            }
            break;
        }
        case 9: { /* qedit: CLSID_AMTimeline CreateEmptyNode + GetDuration + Release */
            set_ctx("vidleg", seed, step, "qedit_timeline");
            HRESULT hr = S_OK;
            if (!st.tl[s0]) {
                hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IAMTimeline, (void **)&st.tl[s0]);
            }
            HRESULT nhr = E_FAIL;
            LONGLONG dur = -1;
            if (st.tl[s0]) {
                /* TIMELINE_MAJOR_TYPE: 1=COMPOSITE, 2=TRACK, 4=SOURCE, 8=TRANSITION, 16=EFFECT, 128=GROUP */
                static const DWORD types[7] = { 1, 2, 4, 8, 16, 128, 999 };
                DWORD ty = types[rng_u32(&rng, 7)];
                IAMTimelineObjC *node = NULL;
                nhr = st.tl[s0]->v->CreateEmptyNode(st.tl[s0], &node, ty);
                if (SUCCEEDED(nhr) && node) node->v->Release(node);
                st.tl[s0]->v->GetDuration(st.tl[s0], &dur);
                if (rng_u32(&rng, 4) == 0) {
                    st.tl[s0]->v->Release(st.tl[s0]);
                    st.tl[s0] = NULL;
                }
            }
            snprintf(info, sizeof(info), "n=%d_d=%lld", SUCCEEDED(nhr) ? 1 : 0, (long long)dur);
            diff_emit("vidleg", seed, step, "qedit_timeline", (uint32_t)(SUCCEEDED(hr) ? nhr : hr), 0, info);
            break;
        }
        case 10: { /* msdmo: DMOEnum + IEnumDMO Next/Reset/Release */
            set_ctx("vidleg", seed, step, "msdmo_enum");
            if (!g_api.DMOEnum) {
                diff_emit("vidleg", seed, step, "msdmo_enum", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            const GUID *cats[3] = { &kDMOCAT_AUDIO_DECODER, &kDMOCAT_VIDEO_DECODER, &kDMOCAT_UNKNOWN };
            int ci = (int)rng_u32(&rng, 3);
            IEnumDMO *en = NULL;
            HRESULT hr = g_api.DMOEnum(cats[ci], 0, 0, NULL, 0, NULL, &en);
            DWORD fetched = 0;
            if (SUCCEEDED(hr) && en) {
                CLSID clsid;
                WCHAR *name = NULL;
                HRESULT nhr = IEnumDMO_Next(en, 1, &clsid, &name, &fetched);
                if (SUCCEEDED(nhr) && fetched > 0 && name) CoTaskMemFree(name);
                IEnumDMO_Reset(en);
                IEnumDMO_Release(en);
            }
            snprintf(info, sizeof(info), "cat=%d_ok=%d", ci, SUCCEEDED(hr) ? 1 : 0);
            diff_emit("vidleg", seed, step, "msdmo_enum", (uint32_t)hr, 0, info);
            break;
        }
        default: { /* msdmo: MoInitMediaType / MoCopyMediaType / MoFreeMediaType */
            set_ctx("vidleg", seed, step, "msdmo_mt");
            if (!g_api.MoInitMediaType || !g_api.MoCopyMediaType || !g_api.MoFreeMediaType) {
                diff_emit("vidleg", seed, step, "msdmo_mt", 0xFFFFFFFFu, 0, "nodll");
                break;
            }
            if (st.dmo_mt_init[s0]) {
                g_api.MoFreeMediaType(&st.dmo_mt[s0]);
                st.dmo_mt_init[s0] = 0;
            }
            DWORD fsz = rng_u32(&rng, 4) == 0 ? 0u : (18u + rng_u32(&rng, 64));
            HRESULT hr = g_api.MoInitMediaType(&st.dmo_mt[s0], fsz);
            HRESULT chr = S_OK;
            int copied = 0;
            if (SUCCEEDED(hr)) {
                st.dmo_mt_init[s0] = 1;
                st.dmo_mt[s0].majortype = kMEDIATYPE_Audio;
                st.dmo_mt[s0].subtype = kMEDIASUBTYPE_PCM;
                st.dmo_mt[s0].formattype = kFORMAT_WaveFormatEx;
                if (st.dmo_mt[s0].pbFormat && fsz > 0) {
                    for (DWORD i = 0; i < fsz; i++) st.dmo_mt[s0].pbFormat[i] = (BYTE)((seed + i) & 0xFF);
                }
                if (s1 != s0) {
                    if (st.dmo_mt_init[s1]) {
                        g_api.MoFreeMediaType(&st.dmo_mt[s1]);
                        st.dmo_mt_init[s1] = 0;
                    }
                    chr = g_api.MoCopyMediaType(&st.dmo_mt[s1], &st.dmo_mt[s0]);
                    if (SUCCEEDED(chr)) {
                        st.dmo_mt_init[s1] = 1;
                        copied = (st.dmo_mt[s1].cbFormat == fsz &&
                                  IsEqualGUID(&st.dmo_mt[s1].majortype, &kMEDIATYPE_Audio));
                    }
                }
            }
            snprintf(info, sizeof(info), "sz=%lu_cp=%d", (unsigned long)fsz, copied);
            diff_emit("vidleg", seed, step, "msdmo_mt", (uint32_t)(SUCCEEDED(hr) ? chr : hr), 0, info);
            break;
        }
        }
    }

    vidleg_cleanup(&st);
}

/* ================================================================== Deterministic Regressions */

static void run_regressions(ATOM cls_atom)
{
    set_ctx("regress", 0, 0, "init");

    /* 1. GDI+ bitmap + path + region + clone roundtrip */
    if (g_api.GdiplusStartup && g_api.GdiplusShutdown && g_api.GdipCreateBitmapFromScan0) {
        GpStartupInput in = { 1, NULL, FALSE, FALSE };
        GpStartupOutput out = { 0 };
        ULONG_PTR tok = 0;
        GpStatus st = g_api.GdiplusStartup(&tok, &in, &out);
        CHECK(st == 0, "GdiplusStartup failed st=%d", st);
        if (st == 0) {
            BYTE px[16 * 16 * 4];
            memset(px, 0, sizeof(px));
            void *bmp = NULL, *gfx = NULL, *pen = NULL, *brush = NULL, *path = NULL, *rgn = NULL, *att = NULL, *cl = NULL;
            CHECK(g_api.GdipCreateBitmapFromScan0(16, 16, 64, GP_PIXFMT_32BPP_ARGB, px, &bmp) == 0 && bmp != NULL,
                  "GdipCreateBitmapFromScan0 failed");
            if (bmp) {
                CHECK(g_api.GdipGetImageGraphicsContext(bmp, &gfx) == 0 && gfx != NULL, "GdipGetImageGraphicsContext failed");
                CHECK(g_api.GdipCreatePen1(0xFFFF0000u, 1.0f, GP_UNIT_PIXEL, &pen) == 0 && pen != NULL, "GdipCreatePen1 failed");
                CHECK(g_api.GdipCreateSolidFill(0xFF00FF00u, &brush) == 0 && brush != NULL, "GdipCreateSolidFill failed");
                CHECK(g_api.GdipCreatePath(0, &path) == 0 && path != NULL, "GdipCreatePath failed");
                if (path) {
                    CHECK(g_api.GdipAddPathRectangle(path, 2.0f, 2.0f, 8.0f, 8.0f) == 0, "GdipAddPathRectangle failed");
                    if (gfx && brush) CHECK(g_api.GdipFillPath(gfx, brush, path) == 0, "GdipFillPath failed");
                    if (gfx && pen)   CHECK(g_api.GdipDrawPath(gfx, pen, path) == 0, "GdipDrawPath failed");
                    CHECK(g_api.GdipCreateRegionPath(path, &rgn) == 0 && rgn != NULL, "GdipCreateRegionPath failed");
                    if (rgn && g_api.GdipCombineRegionRect) {
                        float rf[4] = { 0.0f, 0.0f, 6.0f, 6.0f };
                        CHECK(g_api.GdipCombineRegionRect(rgn, rf, 0) == 0, "GdipCombineRegionRect failed");
                    }
                }
                CHECK(g_api.GdipCreateImageAttributes(&att) == 0 && att != NULL, "GdipCreateImageAttributes failed");
                CHECK(g_api.GdipCloneBitmapAreaI(0, 0, 8, 8, GP_PIXFMT_32BPP_ARGB, bmp, &cl) == 0 && cl != NULL,
                      "GdipCloneBitmapAreaI failed");
                if (cl) g_api.GdipDisposeImage(cl);
                if (att) g_api.GdipDisposeImageAttributes(att);
                if (rgn) g_api.GdipDeleteRegion(rgn);
                if (path) g_api.GdipDeletePath(path);
                if (brush) g_api.GdipDeleteBrush(brush);
                if (pen) g_api.GdipDeletePen(pen);
                if (gfx) g_api.GdipDeleteGraphics(gfx);
                g_api.GdipDisposeImage(bmp);
            }
            g_api.GdiplusShutdown(tok);
        }
    }

    /* 2. WIC PNG encode -> decode roundtrip */
    {
        IWICImagingFactory *wic = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IWICImagingFactory, (void **)&wic);
        CHECK(SUCCEEDED(hr) && wic != NULL, "WIC factory create failed hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && wic) {
            IWICBitmap *bmp = NULL;
            CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 8, 8, &GUID_WICPixelFormat32bppBGRA,
                                                            WICBitmapCacheOnLoad, &bmp)) && bmp,
                  "WIC CreateBitmap failed");
            IStream *stm = NULL;
            if (bmp && SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                IWICBitmapEncoder *enc = NULL;
                if (SUCCEEDED(IWICImagingFactory_CreateEncoder(wic, &GUID_ContainerFormatPng, NULL, &enc)) && enc) {
                    CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache)), "WIC enc init");
                    IWICBitmapFrameEncode *frm = NULL;
                    if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &frm, NULL)) && frm) {
                        IWICBitmapFrameEncode_Initialize(frm, NULL);
                        IWICBitmapFrameEncode_SetSize(frm, 8, 8);
                        WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
                        IWICBitmapFrameEncode_SetPixelFormat(frm, &pf);
                        CHECK(SUCCEEDED(IWICBitmapFrameEncode_WriteSource(frm, (IWICBitmapSource *)bmp, NULL)), "WIC write");
                        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(frm)), "WIC frame commit");
                        IWICBitmapFrameEncode_Release(frm);
                    }
                    CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "WIC enc commit");
                    IWICBitmapEncoder_Release(enc);

                    LARGE_INTEGER z = { { 0, 0 } };
                    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                    IWICBitmapDecoder *dec = NULL;
                    CHECK(SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(wic, stm, NULL, WICDecodeMetadataCacheOnLoad, &dec)) && dec,
                          "WIC PNG decode failed");
                    if (dec) {
                        IWICBitmapFrameDecode *df = NULL;
                        UINT w = 0, h = 0;
                        if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &df)) && df) {
                            IWICBitmapFrameDecode_GetSize(df, &w, &h);
                            CHECK(w == 8 && h == 8, "WIC PNG decoded wrong size %ux%u", w, h);
                            IWICBitmapFrameDecode_Release(df);
                        }
                        IWICBitmapDecoder_Release(dec);
                    }
                }
                IStream_Release(stm);
            }
            if (bmp) IWICBitmap_Release(bmp);
            IWICImagingFactory_Release(wic);
        }
    }

    /* 3. comdlg32 invalid lStructSize must never block and must return CDERR_STRUCTSIZE */
    if (g_api.GetOpenFileNameW && g_api.CommDlgExtendedError) {
        OPENFILENAMEW ofn;
        memset(&ofn, 0, sizeof(ofn));
        ofn.lStructSize = 1;
        CHECK(!g_api.GetOpenFileNameW(&ofn), "GetOpenFileNameW(lStructSize=1) must return FALSE");
        CHECK(g_api.CommDlgExtendedError() == CDERR_STRUCTSIZE,
              "CommDlgExtendedError got 0x%lx, want CDERR_STRUCTSIZE", (unsigned long)g_api.CommDlgExtendedError());
    }

    /* 4. IPropertyStore + IShellLinkW + SHCreateMemStream */
    if (g_api.PSCreateMemoryPropertyStore) {
        IPropertyStore *ps = NULL;
        HRESULT hr = g_api.PSCreateMemoryPropertyStore(&kIID_IPropertyStore, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "PSCreateMemoryPropertyStore failed hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            PROPERTYKEY pk = { kIID_IPropertyStore, 42 };
            PROPVARIANT pv, out;
            PropVariantInit(&pv); PropVariantInit(&out);
            pv.vt = VT_UI4; pv.ulVal = 0x1440u;
            CHECK(SUCCEEDED(IPropertyStore_SetValue(ps, &pk, &pv)), "IPropertyStore SetValue");
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &pk, &out)) && out.vt == VT_UI4 && out.ulVal == 0x1440u,
                  "IPropertyStore GetValue mismatch");
            PropVariantClear(&out);
            DWORD cnt = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &cnt)) && cnt == 1, "IPropertyStore GetCount=%lu", (unsigned long)cnt);
            IPropertyStore_Release(ps);
        }
    }

    /* 5. Hidden window + RegisterDragDrop/RevokeDragDrop + Shell_NotifyIconW add/delete */
    {
        HWND hw = CreateWindowExW(0, (LPCWSTR)(uintptr_t)cls_atom, L"RegWnd",
                                  WS_POPUP, 0, 0, 32, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindowExW failed");
        if (hw) {
            if (g_api.RegisterDragDrop && g_api.RevokeDragDrop) {
                IDropTarget *dt = create_mini_drop_target();
                CHECK(SUCCEEDED(g_api.RegisterDragDrop(hw, dt)), "RegisterDragDrop failed");
                CHECK(SUCCEEDED(g_api.RevokeDragDrop(hw)), "RevokeDragDrop failed");
                IDropTarget_Release(dt);
            }
            DestroyWindow(hw);
        }
    }

    /* 6. mmio memory RIFF roundtrip + MoInitMediaType/MoCopyMediaType/MoFreeMediaType */
    {
        BYTE mbuf[1024] = { 0 };
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.pchBuffer = (HPSTR)mbuf;
        mi.cchBuffer = sizeof(mbuf);
        HMMIO hm = mmioOpenW(NULL, &mi, MMIO_READWRITE);
        CHECK(hm != NULL, "mmioOpenW FOURCC_MEM failed");
        if (hm) {
            MMCKINFO rck = { 0 }, sck = { 0 };
            rck.fccType = mmioFOURCC('T', 'E', 'S', 'T');
            CHECK(mmioCreateChunk(hm, &rck, MMIO_CREATERIFF) == 0, "mmioCreateChunk RIFF");
            sck.ckid = mmioFOURCC('b', 'i', 'n', ' ');
            CHECK(mmioCreateChunk(hm, &sck, 0) == 0, "mmioCreateChunk sub");
            const char msg[] = "TITANIA1440";
            CHECK(mmioWrite(hm, msg, 11) == 11, "mmioWrite");
            CHECK(mmioAscend(hm, &sck, 0) == 0, "mmioAscend sub");
            CHECK(mmioAscend(hm, &rck, 0) == 0, "mmioAscend riff");
            CHECK(mmioClose(hm, 0) == 0, "mmioClose");
        }
        if (g_api.MoInitMediaType && g_api.MoCopyMediaType && g_api.MoFreeMediaType) {
            DMO_MEDIA_TYPE a, b;
            memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
            CHECK(SUCCEEDED(g_api.MoInitMediaType(&a, 32)), "MoInitMediaType");
            a.majortype = kMEDIATYPE_Audio;
            memset(a.pbFormat, 0x5A, 32);
            CHECK(SUCCEEDED(g_api.MoCopyMediaType(&b, &a)), "MoCopyMediaType");
            CHECK(b.cbFormat == 32 && b.pbFormat && b.pbFormat[0] == 0x5A && b.pbFormat[31] == 0x5A, "MoCopyMediaType data");
            CHECK(SUCCEEDED(g_api.MoFreeMediaType(&b)), "MoFreeMediaType b");
            CHECK(SUCCEEDED(g_api.MoFreeMediaType(&a)), "MoFreeMediaType a");
        }
    }
}

/* ================================================================== Main */

int main(int argc, char **argv)
{
    uint64_t base_seed = 1;
    int num_seeds = 32;
    int fixed_steps = 0;
    int pool_mask = 0x7;
    int regress_only = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            base_seed = strtoull(argv[++i], NULL, 0);
            num_seeds = 1;
        } else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            num_seeds = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) {
            fixed_steps = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--heavy")) {
            g_heavy = 1;
            num_seeds = 200;
            g_wd_ms = 300000;
        } else if (!strcmp(argv[i], "--diff-log")) {
            g_diff_log = 1;
        } else if (!strcmp(argv[i], "--regress-only")) {
            regress_only = 1;
        } else if (!strcmp(argv[i], "--pool") && i + 1 < argc) {
            const char *p = argv[++i];
            if (!strcmp(p, "img2d") || !strcmp(p, "0")) pool_mask = 1;
            else if (!strcmp(p, "desk") || !strcmp(p, "1")) pool_mask = 2;
            else if (!strcmp(p, "vidleg") || !strcmp(p, "2")) pool_mask = 4;
            else pool_mask = 0x7;
        }
    }
    if (num_seeds < 1) num_seeds = 1;

    init_dyn_apis();

    HANDLE hwd = CreateThread(NULL, 0, watchdog_proc, NULL, 0, NULL);

    HRESULT co_hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(co_hr), "OleInitialize failed hr=0x%08lx", (unsigned long)co_hr);

    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    _snwprintf(g_tmp_root, MAX_PATH, L"%lsp7f5_fuzz_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_root, NULL);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = desk_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaP7F5DeskCls";
    ATOM cls_atom = RegisterClassExW(&wc);
    CHECK(cls_atom != 0, "RegisterClassExW failed");

    run_regressions(cls_atom);

    if (!regress_only) {
        if (pool_mask & 1) {
            /* Try creating D3D10/D3D12 devices once (WARP -> REF -> HW fallback) so 200-seed sweep stays fast */
            ID3D10Device *d3d10 = NULL;
            if (g_api.D3D10CreateDevice) {
                static const D3D10_DRIVER_TYPE dts[3] = {
                    D3D10_DRIVER_TYPE_WARP, D3D10_DRIVER_TYPE_REFERENCE, D3D10_DRIVER_TYPE_HARDWARE
                };
                for (int k = 0; k < 3 && !d3d10; k++) {
                    g_api.D3D10CreateDevice(NULL, dts[k], NULL, 0, D3D10_SDK_VERSION, &d3d10);
                }
            }
            ID3D12Device *d3d12 = NULL;
            if (g_api.D3D12CreateDevice) {
                g_api.D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&d3d12);
            }
            for (int i = 0; i < num_seeds; i++)
                run_pool_img2d_seed(base_seed + (uint64_t)i, fixed_steps, d3d10, d3d12);
            if (d3d12) ID3D12Device_Release(d3d12);
            if (d3d10) ID3D10Device_Release(d3d10);
        }
        if (pool_mask & 2) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_desk_seed(base_seed + (uint64_t)i, fixed_steps, cls_atom);
        }
        if (pool_mask & 4) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_vidleg_seed(base_seed + (uint64_t)i, fixed_steps);
        }
    }

    if (cls_atom) UnregisterClassW((LPCWSTR)(uintptr_t)cls_atom, GetModuleHandleW(NULL));
    delete_tree_w(g_tmp_root);
    OleUninitialize();

    InterlockedExchange(&g_wd_stop, 1);
    if (hwd) { WaitForSingleObject(hwd, 2000); CloseHandle(hwd); }

    if (g_fails == 0) {
        if (!g_diff_log) {
            printf("TEST_P7F5_SEQ_FUZZ_UI_IMG_1440 OK (seeds=%d steps=%llu checks=%d)\n",
                   num_seeds, (unsigned long long)g_total_steps, g_checks);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P7F5_SEQ_FUZZ_UI_IMG_1440 FAILED (%d failures, %d checks, %llu steps)\n",
            g_fails, g_checks, (unsigned long long)g_total_steps);
    return 1;
}
