/*
 * Smaller builtin DLLs: gdi32 (incl. the D3DKMT entry points DXVK probes), shell32 known
 * folders, ole32, winmm, dwmapi, imm32, version, setupapi, dbghelp, ws2_32 startup, and a
 * few kernel32/advapi32/msvcrt functions DXVK imports.
 */
#include "hc_user.h"
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <wctype.h>
#include <errno.h>

#define S_OK 0
#define S_FALSE 1
#define E_NOTIMPL ((LONG)0x80004001)
#define E_FAIL ((LONG)0x80004005)
#define E_INVALIDARG ((LONG)0x80070057)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)

/* ------------------------------------------------------------------ gdi32 */

static WINAPI HDC hc_GetDC(HWND h) { (void)h; return (HDC)(uintptr_t)0xDC000; }
static WINAPI HDC hc_GetWindowDC(HWND h) { (void)h; return (HDC)(uintptr_t)0xDC000; }
static WINAPI HDC hc_GetDCEx(HWND h, void *r, DWORD f) { (void)h; (void)r; (void)f; return (HDC)(uintptr_t)0xDC000; }
static WINAPI int hc_ReleaseDC(HWND h, HDC dc) { (void)h; (void)dc; return 1; }
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT;
static WINAPI HDC hc_BeginPaint(HWND h, PAINTSTRUCT *ps)
{
    hc_window *w = hc_window_get(h);
    memset(ps, 0, sizeof *ps);
    ps->hdc = (HDC)(uintptr_t)0xDC000;
    if (w) { ps->rcPaint = (RECT){ 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top }; w->needs_paint = false; }
    return ps->hdc;
}
static WINAPI BOOL hc_EndPaint(HWND h, const PAINTSTRUCT *ps) { (void)h; (void)ps; return TRUE; }
static WINAPI int hc_FillRect(HDC dc, const RECT *r, HBRUSH b) { (void)dc; (void)r; (void)b; return 1; }
static WINAPI int hc_FrameRect(HDC dc, const RECT *r, HBRUSH b) { (void)dc; (void)r; (void)b; return 1; }
static WINAPI HDC hc_CreateCompatibleDC(HDC dc) { (void)dc; return (HDC)(uintptr_t)0xDC001; }
static WINAPI HDC hc_CreateDCW(LPCWSTR a, LPCWSTR b, LPCWSTR c, const void *d) { (void)a; (void)b; (void)c; (void)d; return (HDC)(uintptr_t)0xDC002; }
static WINAPI HDC hc_CreateDCA(LPCSTR a, LPCSTR b, LPCSTR c, const void *d) { (void)a; (void)b; (void)c; (void)d; return (HDC)(uintptr_t)0xDC002; }
static WINAPI BOOL hc_DeleteDC(HDC dc) { (void)dc; return TRUE; }
static WINAPI int hc_GetDeviceCaps(HDC dc, int idx)
{
    (void)dc;
    hc_monitor *m = hc_wl_monitor(0);
    switch (idx) {
    case 8: return m->emu_w ? m->emu_w : m->logical_w;     /* HORZRES */
    case 10: return m->emu_h ? m->emu_h : m->logical_h;    /* VERTRES */
    case 12: return 32;                                    /* BITSPIXEL */
    case 14: return 1;                                     /* PLANES */
    case 24: return -1;                                    /* NUMCOLORS */
    case 88: case 90: return 96;                           /* LOGPIXELSX/Y */
    case 116: return (m->refresh_mhz + 500) / 1000;        /* VREFRESH */
    case 117: return m->native_w;                          /* DESKTOPVERTRES (approx) */
    case 118: return m->native_w;                          /* DESKTOPHORZRES */
    case 4: return 527; case 6: return 296;                /* HORZSIZE/VERTSIZE (mm) */
    default: return 0;
    }
}
static WINAPI HANDLE hc_GetStockObject(int i) { return (HANDLE)(uintptr_t)(0x50000 + i); }
static WINAPI HBRUSH hc_CreateSolidBrush(DWORD c) { return (HBRUSH)(uintptr_t)(0x1000000 | (c & 0xFFFFFF)); }
static WINAPI BOOL hc_DeleteObject(HANDLE h) { (void)h; return TRUE; }
static WINAPI HANDLE hc_SelectObject(HDC dc, HANDLE h) { (void)dc; return h; }
static WINAPI int hc_GetObjectW(HANDLE h, int n, void *b) { (void)h; if (b && n > 0) memset(b, 0, n); return 0; }
static WINAPI DWORD hc_SetTextColor(HDC dc, DWORD c) { (void)dc; (void)c; return 0; }
static WINAPI DWORD hc_SetBkColor(HDC dc, DWORD c) { (void)dc; (void)c; return 0xFFFFFF; }
static WINAPI int hc_SetBkMode(HDC dc, int m) { (void)dc; (void)m; return 1; }
static WINAPI BOOL hc_TextOutW(HDC dc, int x, int y, LPCWSTR s, int n) { (void)dc; (void)x; (void)y; (void)s; (void)n; return TRUE; }
static WINAPI BOOL hc_TextOutA(HDC dc, int x, int y, LPCSTR s, int n) { (void)dc; (void)x; (void)y; (void)s; (void)n; return TRUE; }
static WINAPI int hc_DrawTextW(HDC dc, LPCWSTR s, int n, RECT *r, UINT f) { (void)dc; (void)s; (void)n; (void)r; (void)f; return 16; }
static WINAPI HANDLE hc_CreateFontIndirectW(const void *lf) { (void)lf; return (HANDLE)(uintptr_t)0x50010; }
static WINAPI HANDLE hc_CreateFontW(int a, int b, int c, int d, int e, DWORD f, DWORD g, DWORD h, DWORD i, DWORD j, DWORD k, DWORD l, DWORD m, LPCWSTR n) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; (void)k; (void)l; (void)m; (void)n; return (HANDLE)(uintptr_t)0x50010; }
static WINAPI BOOL hc_GetTextExtentPoint32W(HDC dc, LPCWSTR s, int n, SIZE *sz) { (void)dc; (void)s; sz->cx = n * 8; sz->cy = 16; return TRUE; }
static WINAPI BOOL hc_GetTextMetricsW(HDC dc, void *tm) { (void)dc; memset(tm, 0, 60); ((LONG *)tm)[0] = 16; return TRUE; }
static WINAPI int hc_ChoosePixelFormat(HDC dc, const void *pfd) { (void)dc; (void)pfd; HC_FIXME("OpenGL (WGL) is not implemented yet; use Vulkan/D3D via DXVK (roadmap: WGL on EGL/Wayland)\n"); return 0; }
static WINAPI BOOL hc_SetPixelFormat(HDC dc, int f, const void *pfd) { (void)dc; (void)f; (void)pfd; return FALSE; }
static WINAPI int hc_DescribePixelFormat(HDC dc, int f, UINT n, void *pfd) { (void)dc; (void)f; (void)n; (void)pfd; return 0; }
static WINAPI BOOL hc_SwapBuffers(HDC dc) { (void)dc; return FALSE; }
static WINAPI BOOL hc_GetDeviceGammaRamp(HDC dc, void *r) { (void)dc; WORD *w = r; for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) w[c * 256 + i] = (WORD)(i * 257); return TRUE; }
static WINAPI BOOL hc_SetDeviceGammaRamp(HDC dc, void *r) { (void)dc; (void)r; return TRUE; }
static WINAPI HANDLE hc_CreateDIBSection(HDC dc, const void *bmi, UINT u, void **bits, HANDLE s, DWORD o)
{
    (void)dc; (void)u; (void)s; (void)o;
    const LONG *h = bmi; LONG w = h[1], hh = h[2] < 0 ? -h[2] : h[2]; WORD bpp = ((const WORD *)bmi)[7];
    size_t sz = (size_t)((w * bpp + 31) / 32 * 4) * hh;
    *bits = calloc(1, sz ? sz : 4);
    return (HANDLE)*bits;
}
static WINAPI HANDLE hc_CreateBitmap(int w, int h, UINT p, UINT b, const void *bits) { (void)w; (void)h; (void)p; (void)b; (void)bits; return (HANDLE)(uintptr_t)0x50020; }
static WINAPI HANDLE hc_CreateCompatibleBitmap(HDC dc, int w, int h) { (void)dc; (void)w; (void)h; return (HANDLE)(uintptr_t)0x50020; }
static WINAPI BOOL hc_BitBlt(HDC a, int x, int y, int w, int h, HDC b, int x2, int y2, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)b; (void)x2; (void)y2; (void)rop; return TRUE; }
static WINAPI BOOL hc_StretchBlt(HDC a, int x, int y, int w, int h, HDC b, int x2, int y2, int w2, int h2, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)b; (void)x2; (void)y2; (void)w2; (void)h2; (void)rop; return TRUE; }
static WINAPI int hc_StretchDIBits(HDC a, int x, int y, int w, int h, int x2, int y2, int w2, int h2, const void *bits, const void *bmi, UINT u, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)x2; (void)y2; (void)w2; (void)h2; (void)bits; (void)bmi; (void)u; (void)rop; return h2; }
static WINAPI int hc_SetDIBitsToDevice(HDC a, int x, int y, DWORD w, DWORD h, int x2, int y2, UINT s, UINT n, const void *b, const void *bmi, UINT u) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)x2; (void)y2; (void)s; (void)b; (void)bmi; (void)u; return (int)n; }
static WINAPI HANDLE hc_CreateRectRgn(int a, int b, int c, int d) { (void)a; (void)b; (void)c; (void)d; return (HANDLE)(uintptr_t)0x50030; }
static WINAPI int hc_CombineRgn(HANDLE a, HANDLE b, HANDLE c, int m) { (void)a; (void)b; (void)c; (void)m; return 2; }
static WINAPI int hc_SetWindowRgn(HWND h, HANDLE r, BOOL b) { (void)h; (void)r; (void)b; return 1; }
static WINAPI int hc_GetRegionData(HANDLE r, DWORD n, void *d) { (void)r; (void)n; (void)d; return 0; }
static WINAPI int hc_SaveDC(HDC dc) { (void)dc; return 1; }
static WINAPI BOOL hc_RestoreDC(HDC dc, int n) { (void)dc; (void)n; return TRUE; }
static WINAPI int hc_EnumFontFamiliesExW(HDC dc, void *lf, void *fn, LPARAM l, DWORD f) { (void)dc; (void)lf; (void)fn; (void)l; (void)f; return 1; }
static WINAPI int hc_AddFontResourceExW(LPCWSTR n, DWORD f, void *r) { (void)n; (void)f; (void)r; return 1; }

/* D3DKMT: no kernel-mode display driver interface on Linux. DXVK treats failures as
 * "feature unavailable" (shared resources via KMT handles, keyed mutexes, scanline). */
#define KMT_UNSUPPORTED(name) static WINAPI NTSTATUS hc_##name(void *p) { (void)p; return STATUS_NOT_SUPPORTED; }
KMT_UNSUPPORTED(D3DKMTCloseAdapter) KMT_UNSUPPORTED(D3DKMTCreateDCFromMemory) KMT_UNSUPPORTED(D3DKMTCreateDevice) KMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
KMT_UNSUPPORTED(D3DKMTDestroyAllocation) KMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory) KMT_UNSUPPORTED(D3DKMTDestroyDevice) KMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
KMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject) KMT_UNSUPPORTED(D3DKMTEscape) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromLuid) KMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
KMT_UNSUPPORTED(D3DKMTOpenResource2) KMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle) KMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject) KMT_UNSUPPORTED(D3DKMTQueryResourceInfo) KMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
KMT_UNSUPPORTED(D3DKMTShareObjects) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromHdc) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromGdiDisplayName)
KMT_UNSUPPORTED(D3DKMTEnumAdapters2) KMT_UNSUPPORTED(D3DKMTQueryAdapterInfo) KMT_UNSUPPORTED(D3DKMTCheckVidPnExclusiveOwnership)
KMT_UNSUPPORTED(D3DKMTSetVidPnSourceOwner) KMT_UNSUPPORTED(D3DKMTQueryVideoMemoryInfo) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromDeviceName)
KMT_UNSUPPORTED(D3DKMTAcquireKeyedMutex) KMT_UNSUPPORTED(D3DKMTReleaseKeyedMutex)
static WINAPI NTSTATUS hc_D3DKMTGetScanLine(void *p)
{
    /* { D3DKMT_HANDLE hAdapter; VIDPN_SOURCE_ID; BOOLEAN InVerticalBlank; UINT ScanLine; } */
    uint8_t *b = p; uint64_t t = hc_monotonic_100ns() % 166667;   /* ~60 Hz synthetic beam */
    b[8] = t > 160000; *(UINT *)(b + 12) = (UINT)(t * 1125 / 166667);
    return 0;
}

HC_EXPORTS("gdi32", gdi32,
    HC_X(GetDC), HC_X(GetWindowDC), HC_X(GetDCEx), HC_X(ReleaseDC), HC_X(BeginPaint), HC_X(EndPaint), HC_X(FillRect), HC_X(FrameRect),
    HC_X(CreateCompatibleDC), HC_X(CreateDCW), HC_X(CreateDCA), HC_X(DeleteDC), HC_X(GetDeviceCaps), HC_X(GetStockObject), HC_X(CreateSolidBrush),
    HC_X(DeleteObject), HC_X(SelectObject), HC_X(GetObjectW), { "GetObjectA", (void *)hc_GetObjectW }, HC_X(SetTextColor), HC_X(SetBkColor),
    HC_X(SetBkMode), HC_X(TextOutW), HC_X(TextOutA), HC_X(DrawTextW), HC_X(CreateFontIndirectW), HC_X(CreateFontW), HC_X(GetTextExtentPoint32W),
    HC_X(GetTextMetricsW), HC_X(ChoosePixelFormat), HC_X(SetPixelFormat), HC_X(DescribePixelFormat), HC_X(SwapBuffers), HC_X(GetDeviceGammaRamp),
    HC_X(SetDeviceGammaRamp), HC_X(CreateDIBSection), HC_X(CreateBitmap), HC_X(CreateCompatibleBitmap), HC_X(BitBlt), HC_X(StretchBlt),
    HC_X(StretchDIBits), HC_X(SetDIBitsToDevice), HC_X(CreateRectRgn), HC_X(CombineRgn), HC_X(SetWindowRgn), HC_X(GetRegionData), HC_X(SaveDC),
    HC_X(RestoreDC), HC_X(EnumFontFamiliesExW), HC_X(AddFontResourceExW),
    HC_X(D3DKMTCloseAdapter), HC_X(D3DKMTCreateDCFromMemory), HC_X(D3DKMTCreateDevice), HC_X(D3DKMTCreateKeyedMutex2), HC_X(D3DKMTDestroyAllocation),
    HC_X(D3DKMTDestroyDCFromMemory), HC_X(D3DKMTDestroyDevice), HC_X(D3DKMTDestroyKeyedMutex), HC_X(D3DKMTDestroySynchronizationObject),
    HC_X(D3DKMTEscape), HC_X(D3DKMTOpenAdapterFromLuid), HC_X(D3DKMTOpenKeyedMutex), HC_X(D3DKMTOpenResource2), HC_X(D3DKMTOpenResourceFromNtHandle),
    HC_X(D3DKMTOpenSyncObjectFromNtHandle), HC_X(D3DKMTOpenSynchronizationObject), HC_X(D3DKMTQueryResourceInfo),
    HC_X(D3DKMTQueryResourceInfoFromNtHandle), HC_X(D3DKMTShareObjects), HC_X(D3DKMTOpenAdapterFromHdc), HC_X(D3DKMTOpenAdapterFromGdiDisplayName),
    HC_X(D3DKMTEnumAdapters2), HC_X(D3DKMTQueryAdapterInfo), HC_X(D3DKMTCheckVidPnExclusiveOwnership), HC_X(D3DKMTSetVidPnSourceOwner),
    HC_X(D3DKMTQueryVideoMemoryInfo), HC_X(D3DKMTOpenAdapterFromDeviceName), HC_X(D3DKMTAcquireKeyedMutex), HC_X(D3DKMTReleaseKeyedMutex),
    HC_X(D3DKMTGetScanLine))

/* ------------------------------------------------------------------ shell32: known folders */

static void ensure_dir(const char *winpath) { char *u = hc_win_to_unix(winpath); char cmd[8]; (void)cmd; mkdir(u, 0755); free(u); }

static bool folder_path(int csidl, char *out, size_t n)
{
    char *v = NULL;
    switch (csidl & 0xFF) {
    case 0x1A: v = hc_env_get("APPDATA"); break;                         /* CSIDL_APPDATA */
    case 0x1C: v = hc_env_get("LOCALAPPDATA"); break;                    /* CSIDL_LOCAL_APPDATA */
    case 0x23: v = strdup("C:\\ProgramData"); break;                     /* CSIDL_COMMON_APPDATA */
    case 0x28: v = hc_env_get("USERPROFILE"); break;                     /* CSIDL_PROFILE */
    case 0x24: v = strdup("C:\\windows"); break;
    case 0x25: case 0x29: v = strdup("C:\\windows\\system32"); break;
    case 0x26: case 0x2A: v = strdup("C:\\Program Files"); break;
    case 0x2B: v = strdup("C:\\Program Files\\Common Files"); break;
    case 0x14: v = strdup("C:\\windows\\Fonts"); break;
    case 0x05: case 0x2E: { char *p = hc_env_get("USERPROFILE"); snprintf(out, n, "%s\\Documents", p); free(p); ensure_dir(out); return true; }
    case 0x10: case 0x00: { char *p = hc_env_get("USERPROFILE"); snprintf(out, n, "%s\\Desktop", p); free(p); ensure_dir(out); return true; }
    case 0x0D: case 0x0E: case 0x27: { char *p = hc_env_get("USERPROFILE"); snprintf(out, n, "%s\\Documents", p); free(p); return true; }
    default: return false;
    }
    if (!v) return false;
    snprintf(out, n, "%s", v); free(v);
    return true;
}
static WINAPI LONG hc_SHGetFolderPathW(HWND h, int csidl, HANDLE tok, DWORD f, LPWSTR path)
{
    (void)h; (void)tok; (void)f; char p[MAX_PATH];
    if (!folder_path(csidl, p, sizeof p)) return E_FAIL;
    if (csidl & 0x8000) ensure_dir(p);
    hc_utf8_to_utf16(p, -1, path, MAX_PATH);
    return S_OK;
}
static WINAPI LONG hc_SHGetFolderPathA(HWND h, int csidl, HANDLE tok, DWORD f, LPSTR path)
{ (void)h; (void)tok; (void)f; if (!folder_path(csidl, path, MAX_PATH)) return E_FAIL; if (csidl & 0x8000) ensure_dir(path); return S_OK; }
static WINAPI BOOL hc_SHGetSpecialFolderPathW(HWND h, LPWSTR p, int csidl, BOOL c) { return hc_SHGetFolderPathW(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
static WINAPI BOOL hc_SHGetSpecialFolderPathA(HWND h, LPSTR p, int csidl, BOOL c) { return hc_SHGetFolderPathA(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
typedef struct { DWORD d1; WORD d2, d3; BYTE d4[8]; } GUID;
static WINAPI void *hc_CoTaskMemAlloc(SIZE_T n);
static WINAPI LONG hc_SHGetKnownFolderPath(const GUID *id, DWORD f, HANDLE tok, LPWSTR *out)
{
    (void)f; (void)tok; char p[MAX_PATH]; char *up = hc_env_get("USERPROFILE");
    switch (id->d1) {
    case 0x3EB685DB: folder_path(0x1A, p, sizeof p); break;                             /* RoamingAppData */
    case 0xF1B32785: folder_path(0x1C, p, sizeof p); break;                             /* LocalAppData */
    case 0xA520A1A4: snprintf(p, sizeof p, "%s\\AppData\\LocalLow", up); ensure_dir(p); break;
    case 0xFDD39AD0: snprintf(p, sizeof p, "%s\\Documents", up); ensure_dir(p); break;
    case 0x4C5C32FF: snprintf(p, sizeof p, "%s\\Saved Games", up); ensure_dir(p); break;
    case 0x62AB5D82: snprintf(p, sizeof p, "C:\\ProgramData"); break;
    case 0x5E6C858F: snprintf(p, sizeof p, "%s", up); break;
    case 0xB4BFCC3A: snprintf(p, sizeof p, "%s\\Desktop", up); ensure_dir(p); break;
    case 0x374DE290: snprintf(p, sizeof p, "%s\\Downloads", up); ensure_dir(p); break;
    case 0x905E63B6: snprintf(p, sizeof p, "C:\\Program Files"); break;
    case 0xF38BF404: snprintf(p, sizeof p, "C:\\windows"); break;
    case 0x1AC14E77: snprintf(p, sizeof p, "C:\\windows\\system32"); break;
    case 0x33E28130: snprintf(p, sizeof p, "%s\\Pictures", up); ensure_dir(p); break;
    case 0x4BD8D571: snprintf(p, sizeof p, "%s\\Music", up); ensure_dir(p); break;
    case 0x18989B1D: snprintf(p, sizeof p, "%s\\Videos", up); ensure_dir(p); break;
    default: free(up); *out = NULL; return E_FAIL;
    }
    free(up);
    WCHAR *w = hc_u2w(p, -1); size_t l = (hc_wcslen(w) + 1) * 2;
    *out = hc_CoTaskMemAlloc(l); memcpy(*out, w, l); free(w);
    return S_OK;
}
static WINAPI LONG hc_SHCreateDirectoryExW(HWND h, LPCWSTR p, void *sa)
{
    (void)h; (void)sa; char *a = hc_w2u(p, -1), *u = hc_win_to_unix(a); free(a);
    for (char *c = u + 1; *c; c++) if (*c == '/') { *c = 0; mkdir(u, 0755); *c = '/'; }
    int r = mkdir(u, 0755); free(u);
    return r == 0 ? 0 : (errno == EEXIST ? 183 : 3);
}
static WINAPI LONG hc_SHCreateDirectoryExA(HWND h, LPCSTR p, void *sa) { WCHAR *w = hc_u2w(p, -1); LONG r = hc_SHCreateDirectoryExW(h, w, sa); free(w); return r; }
static WINAPI HINSTANCE hc_ShellExecuteW(HWND h, LPCWSTR op, LPCWSTR file, LPCWSTR par, LPCWSTR dir, int sh)
{ (void)h; (void)op; (void)par; (void)dir; (void)sh; char *f = hc_w2u(file ? file : (LPCWSTR)u"", -1); hc_log("ShellExecute(%s) not supported\n", f); free(f); return (HINSTANCE)(uintptr_t)2; }
static WINAPI HINSTANCE hc_ShellExecuteA(HWND h, LPCSTR op, LPCSTR file, LPCSTR par, LPCSTR dir, int sh) { (void)h; (void)op; (void)par; (void)dir; (void)sh; hc_log("ShellExecute(%s) not supported\n", file ? file : ""); return (HINSTANCE)(uintptr_t)2; }
static WINAPI LPWSTR *hc_CommandLineToArgvW(LPCWSTR cl, int *argc)
{
    /* Windows rules: backslashes before quotes, "" inside quotes */
    size_t n = hc_wcslen(cl);
    WCHAR **argv = hc_CoTaskMemAlloc(sizeof(WCHAR *) * (n / 2 + 2) + (n + 1) * 2 * 2);
    WCHAR *buf = (WCHAR *)(argv + n / 2 + 2), *o = buf;
    int c = 0; const WCHAR *p = cl;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        argv[c++] = o;
        bool q = false;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            int bs = 0; while (*p == '\\') { bs++; p++; }
            if (*p == '"') { for (int i = 0; i < bs / 2; i++) *o++ = '\\'; if (bs % 2) *o++ = *p++; else { if (q && p[1] == '"') { *o++ = '"'; p += 2; } else { q = !q; p++; } } }
            else { for (int i = 0; i < bs; i++) *o++ = '\\'; if (*p) *o++ = *p++; }
        }
        *o++ = 0;
    }
    argv[c] = NULL; *argc = c;
    return argv;
}
static WINAPI BOOL hc_IsUserAnAdmin(void) { return FALSE; }

HC_EXPORTS("shell32", shell32,
    HC_X(SHGetFolderPathW), HC_X(SHGetFolderPathA), HC_X(SHGetSpecialFolderPathW), HC_X(SHGetSpecialFolderPathA), HC_X(SHGetKnownFolderPath),
    HC_X(SHCreateDirectoryExW), HC_X(SHCreateDirectoryExA), HC_X(ShellExecuteW), HC_X(ShellExecuteA), HC_X(CommandLineToArgvW), HC_X(IsUserAnAdmin))

/* ------------------------------------------------------------------ ole32 */

static __thread int com_init;
static WINAPI LONG hc_CoInitializeEx(void *r, DWORD m) { (void)r; (void)m; return com_init++ ? S_FALSE : S_OK; }
static WINAPI LONG hc_CoInitialize(void *r) { return hc_CoInitializeEx(r, 2); }
static WINAPI void hc_CoUninitialize(void) { if (com_init) com_init--; }
static WINAPI LONG hc_OleInitialize(void *r) { return hc_CoInitializeEx(r, 2); }
static WINAPI void hc_OleUninitialize(void) { hc_CoUninitialize(); }
static WINAPI LONG hc_CoCreateInstance(const GUID *cls, void *outer, DWORD ctx, const GUID *iid, void **out)
{
    (void)outer; (void)ctx; (void)iid;
    HC_TRACE("CoCreateInstance({%08x-...}) -> class not registered\n", cls ? cls->d1 : 0);
    *out = NULL;
    return (LONG)0x80040154;   /* REGDB_E_CLASSNOTREG; COM servers (XAudio2, MMDevAPI, MF) are roadmap */
}
static WINAPI LONG hc_CoCreateInstanceEx(const GUID *cls, void *o, DWORD c, void *si, DWORD n, void *r) { (void)o; (void)c; (void)si; (void)n; (void)r; (void)cls; return (LONG)0x80040154; }
static WINAPI LONG hc_CoGetClassObject(const GUID *c, DWORD x, void *s, const GUID *i, void **o) { (void)c; (void)x; (void)s; (void)i; *o = NULL; return (LONG)0x80040154; }
static WINAPI void *hc_CoTaskMemAlloc(SIZE_T n) { return malloc(n ? n : 1); }
static WINAPI void *hc_CoTaskMemRealloc(void *p, SIZE_T n) { return realloc(p, n); }
static WINAPI void hc_CoTaskMemFree(void *p) { free(p); }
static WINAPI LONG hc_CoCreateGuid(GUID *g) { syscall(SYS_getrandom, g, sizeof *g, 0); g->d3 = (WORD)((g->d3 & 0x0FFF) | 0x4000); g->d4[0] = (BYTE)((g->d4[0] & 0x3F) | 0x80); return S_OK; }
static WINAPI int hc_StringFromGUID2(const GUID *g, LPWSTR s, int n)
{
    char b[40]; snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g->d1, g->d2, g->d3, g->d4[0], g->d4[1], g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    if (n < 39) return 0;
    hc_utf8_to_utf16(b, -1, s, n); return 39;
}
static WINAPI LONG hc_CLSIDFromString(LPCWSTR s, GUID *g)
{
    char *a = hc_w2u(s, -1); unsigned d4[8];
    int r = sscanf(a, "{%8x-%4hx-%4hx-%2x%2x-%2x%2x%2x%2x%2x%2x}", &g->d1, &g->d2, &g->d3, &d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7]);
    free(a);
    for (int i = 0; i < 8; i++) g->d4[i] = (BYTE)d4[i];
    return r == 11 ? S_OK : (LONG)0x800401F3;
}
static WINAPI LONG hc_PropVariantClear(void *p) { memset(p, 0, 16); return S_OK; }
static WINAPI LONG hc_CoInitializeSecurity(void *a, LONG b, void *c, void *d, DWORD e, DWORD f, void *g, DWORD h, void *i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return S_OK; }
static WINAPI LONG hc_CoSetProxyBlanket(void *a, DWORD b, DWORD c, void *d, DWORD e, DWORD f, void *g, DWORD h) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return S_OK; }
static WINAPI LONG hc_CoRegisterMessageFilter(void *a, void **b) { (void)a; if (b) *b = NULL; return S_OK; }
static WINAPI void *hc_SysAllocString(LPCWSTR s) { if (!s) return NULL; size_t l = hc_wcslen(s); uint32_t *b = malloc(4 + (l + 1) * 2); b[0] = (uint32_t)(l * 2); memcpy(b + 1, s, (l + 1) * 2); return b + 1; }
static WINAPI void hc_SysFreeString(void *s) { if (s) free((uint32_t *)s - 1); }
static WINAPI UINT hc_SysStringLen(void *s) { return s ? ((uint32_t *)s)[-1] / 2 : 0; }
static WINAPI void hc_VariantInit(void *v) { memset(v, 0, 24); }
static WINAPI LONG hc_VariantClear(void *v) { memset(v, 0, 24); return S_OK; }

HC_EXPORTS("ole32", ole32,
    HC_X(CoInitializeEx), HC_X(CoInitialize), HC_X(CoUninitialize), HC_X(OleInitialize), HC_X(OleUninitialize), HC_X(CoCreateInstance),
    HC_X(CoCreateInstanceEx), HC_X(CoGetClassObject), HC_X(CoTaskMemAlloc), HC_X(CoTaskMemRealloc), HC_X(CoTaskMemFree), HC_X(CoCreateGuid),
    HC_X(StringFromGUID2), HC_X(CLSIDFromString), { "IIDFromString", (void *)hc_CLSIDFromString }, HC_X(PropVariantClear),
    HC_X(CoInitializeSecurity), HC_X(CoSetProxyBlanket), HC_X(CoRegisterMessageFilter), HC_X(SysAllocString), HC_X(SysFreeString),
    HC_X(SysStringLen), HC_X(VariantInit), HC_X(VariantClear))

/* ------------------------------------------------------------------ winmm, dwmapi, imm32, version, setupapi, dbghelp, hid */

static WINAPI UINT hc_timeBeginPeriod(UINT p) { (void)p; return 0; }
static WINAPI UINT hc_timeEndPeriod(UINT p) { (void)p; return 0; }
static WINAPI UINT hc_timeGetDevCaps(UINT *c, UINT n) { if (n >= 8) { c[0] = 1; c[1] = 1000000; } return 0; }
static WINAPI DWORD hc_winmm_timeGetTime(void) { return (DWORD)(hc_monotonic_100ns() / 10000); }
static WINAPI UINT hc_waveOutGetNumDevs(void) { return 0; }
static WINAPI UINT hc_midiOutGetNumDevs(void) { return 0; }
static WINAPI UINT hc_joyGetNumDevs(void) { return 0; }
static WINAPI UINT hc_joyGetPosEx(UINT i, void *p) { (void)i; (void)p; return 167; /* JOYERR_UNPLUGGED */ }
static WINAPI UINT hc_joyGetDevCapsW(UINT_PTR i, void *c, UINT n) { (void)i; (void)c; (void)n; return 167; }
static WINAPI BOOL hc_PlaySoundW(LPCWSTR s, HMODULE m, DWORD f) { (void)s; (void)m; (void)f; return TRUE; }
static WINAPI UINT hc_timeSetEvent(UINT d, UINT r, void *cb, DWORD_PTR u, UINT f) { (void)d; (void)r; (void)cb; (void)u; (void)f; HC_FIXME("timeSetEvent\n"); return 1; }
static WINAPI UINT hc_timeKillEvent(UINT id) { (void)id; return 0; }

static WINAPI LONG hc_DwmIsCompositionEnabled(BOOL *e) { *e = TRUE; return S_OK; }
static WINAPI LONG hc_DwmFlush(void) { struct timespec ts = { 0, 1000000 }; nanosleep(&ts, NULL); return S_OK; }
static WINAPI LONG hc_DwmGetWindowAttribute(HWND h, DWORD a, void *v, DWORD n)
{
    hc_window *w = hc_window_get(h);
    if (a == 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */ && w && n >= 16) { memcpy(v, &w->rect, 16); return S_OK; }
    if (n >= 4) memset(v, 0, n);
    return S_OK;
}
static WINAPI LONG hc_DwmSetWindowAttribute(HWND h, DWORD a, const void *v, DWORD n) { (void)h; (void)a; (void)v; (void)n; return S_OK; }
static WINAPI LONG hc_DwmExtendFrameIntoClientArea(HWND h, const void *m) { (void)h; (void)m; return S_OK; }
static WINAPI LONG hc_DwmEnableMMCSS(BOOL e) { (void)e; return S_OK; }
static WINAPI LONG hc_DwmGetCompositionTimingInfo(HWND h, void *t)
{
    (void)h; uint8_t *b = t; UINT sz = *(UINT *)b; memset(b + 4, 0, sz - 4);
    hc_monitor *m = hc_wl_monitor(0);
    *(UINT *)(b + 4) = (UINT)m->refresh_mhz; *(UINT *)(b + 8) = 1000;   /* rateRefresh */
    *(ULONGLONG *)(b + 12) = (ULONGLONG)(10000000000LL / (m->refresh_mhz ? m->refresh_mhz : 60000));   /* qpcRefreshPeriod */
    return S_OK;
}
static WINAPI LONG hc_DwmGetColorizationColor(DWORD *c, BOOL *o) { *c = 0xFF336699; *o = TRUE; return S_OK; }
static WINAPI LONG hc_DwmEnableBlurBehindWindow(HWND h, const void *b) { (void)h; (void)b; return S_OK; }

static WINAPI HANDLE hc_ImmGetContext(HWND h) { (void)h; return NULL; }
static WINAPI BOOL hc_ImmReleaseContext(HWND h, HANDLE c) { (void)h; (void)c; return TRUE; }
static WINAPI HANDLE hc_ImmAssociateContext(HWND h, HANDLE c) { (void)h; (void)c; return NULL; }
static WINAPI BOOL hc_ImmAssociateContextEx(HWND h, HANDLE c, DWORD f) { (void)h; (void)c; (void)f; return TRUE; }
static WINAPI BOOL hc_ImmDisableIME(DWORD t) { (void)t; return TRUE; }
static WINAPI LONG hc_ImmGetCompositionStringW(HANDLE c, DWORD i, void *b, DWORD n) { (void)c; (void)i; (void)b; (void)n; return 0; }
static WINAPI BOOL hc_ImmSetCompositionWindow(HANDLE c, void *f) { (void)c; (void)f; return TRUE; }
static WINAPI BOOL hc_ImmSetCandidateWindow(HANDLE c, void *f) { (void)c; (void)f; return TRUE; }
static WINAPI BOOL hc_ImmGetOpenStatus(HANDLE c) { (void)c; return FALSE; }
static WINAPI BOOL hc_ImmSetOpenStatus(HANDLE c, BOOL o) { (void)c; (void)o; return TRUE; }
static WINAPI BOOL hc_ImmNotifyIME(HANDLE c, DWORD a, DWORD i, DWORD v) { (void)c; (void)a; (void)i; (void)v; return TRUE; }
static WINAPI HWND hc_ImmGetDefaultIMEWnd(HWND h) { (void)h; return NULL; }
static WINAPI BOOL hc_ImmIsIME(HANDLE l) { (void)l; return FALSE; }

static WINAPI DWORD hc_GetFileVersionInfoSizeW(LPCWSTR f, DWORD *h) { (void)f; if (h) *h = 0; hc_set_last_error(1813); return 0; }
static WINAPI DWORD hc_GetFileVersionInfoSizeA(LPCSTR f, DWORD *h) { (void)f; if (h) *h = 0; hc_set_last_error(1813); return 0; }
static WINAPI BOOL hc_GetFileVersionInfoW(LPCWSTR f, DWORD h, DWORD n, void *d) { (void)f; (void)h; (void)n; (void)d; return FALSE; }
static WINAPI BOOL hc_GetFileVersionInfoA(LPCSTR f, DWORD h, DWORD n, void *d) { (void)f; (void)h; (void)n; (void)d; return FALSE; }
static WINAPI BOOL hc_VerQueryValueW(const void *b, LPCWSTR s, void **p, UINT *n) { (void)b; (void)s; *p = NULL; *n = 0; return FALSE; }
static WINAPI BOOL hc_VerQueryValueA(const void *b, LPCSTR s, void **p, UINT *n) { (void)b; (void)s; *p = NULL; *n = 0; return FALSE; }
static WINAPI DWORD hc_GetFileVersionInfoSizeExW(DWORD fl, LPCWSTR f, DWORD *h) { (void)fl; return hc_GetFileVersionInfoSizeW(f, h); }
static WINAPI BOOL hc_GetFileVersionInfoExW(DWORD fl, LPCWSTR f, DWORD h, DWORD n, void *d) { (void)fl; return hc_GetFileVersionInfoW(f, h, n, d); }

static WINAPI HANDLE hc_SetupDiGetClassDevsW(const GUID *g, LPCWSTR e, HWND p, DWORD f) { (void)g; (void)e; (void)p; (void)f; return INVALID_HANDLE_VALUE; }
static WINAPI BOOL hc_SetupDiEnumDeviceInterfaces(HANDLE s, void *d, const GUID *g, DWORD i, void *o) { (void)s; (void)d; (void)g; (void)i; (void)o; hc_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL hc_SetupDiGetDeviceInterfaceDetailW(HANDLE s, void *d, void *o, DWORD n, DWORD *r, void *i) { (void)s; (void)d; (void)o; (void)n; (void)r; (void)i; return FALSE; }
static WINAPI HANDLE hc_SetupDiOpenDevRegKey(HANDLE s, void *d, DWORD sc, DWORD p, DWORD t, DWORD a) { (void)s; (void)d; (void)sc; (void)p; (void)t; (void)a; return INVALID_HANDLE_VALUE; }
static WINAPI BOOL hc_SetupDiDestroyDeviceInfoList(HANDLE s) { (void)s; return TRUE; }
static WINAPI BOOL hc_SetupDiEnumDeviceInfo(HANDLE s, DWORD i, void *d) { (void)s; (void)i; (void)d; hc_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL hc_SetupDiGetDeviceRegistryPropertyW(HANDLE s, void *d, DWORD p, DWORD *t, BYTE *b, DWORD n, DWORD *r) { (void)s; (void)d; (void)p; (void)t; (void)b; (void)n; (void)r; return FALSE; }
static WINAPI void hc_HidD_GetHidGuid(GUID *g) { memset(g, 0, sizeof *g); g->d1 = 0x4D1E55B2; g->d2 = 0xF16F; g->d3 = 0x11CF; }

static WINAPI BOOL hc_SymInitialize(HANDLE p, LPCSTR s, BOOL i) { (void)p; (void)s; (void)i; return TRUE; }
static WINAPI BOOL hc_SymCleanup(HANDLE p) { (void)p; return TRUE; }
static WINAPI DWORD hc_SymSetOptions(DWORD o) { return o; }
static WINAPI BOOL hc_SymFromAddr(HANDLE p, DWORD64 a, DWORD64 *d, void *s) { (void)p; (void)a; (void)d; (void)s; return FALSE; }
static WINAPI BOOL hc_MiniDumpWriteDump(HANDLE p, DWORD id, HANDLE f, int t, void *e, void *u, void *c) { (void)p; (void)id; (void)f; (void)t; (void)e; (void)u; (void)c; return FALSE; }
static WINAPI BOOL hc_StackWalk64(DWORD m, HANDLE p, HANDLE t, void *f, void *c, void *r, void *fa, void *mb, void *tr) { (void)m; (void)p; (void)t; (void)f; (void)c; (void)r; (void)fa; (void)mb; (void)tr; return FALSE; }

HC_EXPORTS("winmm", winmm,
    HC_X(timeBeginPeriod), HC_X(timeEndPeriod), HC_X(timeGetDevCaps), { "timeGetTime", (void *)hc_winmm_timeGetTime }, HC_X(waveOutGetNumDevs),
    HC_X(midiOutGetNumDevs), HC_X(joyGetNumDevs), HC_X(joyGetPosEx), HC_X(joyGetDevCapsW), HC_X(PlaySoundW), HC_X(timeSetEvent), HC_X(timeKillEvent))
HC_EXPORTS("dwmapi", dwmapi,
    HC_X(DwmIsCompositionEnabled), HC_X(DwmFlush), HC_X(DwmGetWindowAttribute), HC_X(DwmSetWindowAttribute), HC_X(DwmExtendFrameIntoClientArea),
    HC_X(DwmEnableMMCSS), HC_X(DwmGetCompositionTimingInfo), HC_X(DwmGetColorizationColor), HC_X(DwmEnableBlurBehindWindow))
HC_EXPORTS("imm32", imm32,
    HC_X(ImmGetContext), HC_X(ImmReleaseContext), HC_X(ImmAssociateContext), HC_X(ImmAssociateContextEx), HC_X(ImmDisableIME),
    HC_X(ImmGetCompositionStringW), HC_X(ImmSetCompositionWindow), HC_X(ImmSetCandidateWindow), HC_X(ImmGetOpenStatus), HC_X(ImmSetOpenStatus),
    HC_X(ImmNotifyIME), HC_X(ImmGetDefaultIMEWnd), HC_X(ImmIsIME))
HC_EXPORTS("version", version,
    HC_X(GetFileVersionInfoSizeW), HC_X(GetFileVersionInfoSizeA), HC_X(GetFileVersionInfoW), HC_X(GetFileVersionInfoA), HC_X(VerQueryValueW),
    HC_X(VerQueryValueA), HC_X(GetFileVersionInfoSizeExW), HC_X(GetFileVersionInfoExW))
HC_EXPORTS("setupapi", setupapi,
    HC_X(SetupDiGetClassDevsW), HC_X(SetupDiEnumDeviceInterfaces), HC_X(SetupDiGetDeviceInterfaceDetailW), HC_X(SetupDiOpenDevRegKey),
    HC_X(SetupDiDestroyDeviceInfoList), HC_X(SetupDiEnumDeviceInfo), HC_X(SetupDiGetDeviceRegistryPropertyW), HC_X(HidD_GetHidGuid))
HC_EXPORTS("dbghelp", dbghelp,
    HC_X(SymInitialize), HC_X(SymCleanup), HC_X(SymSetOptions), HC_X(SymFromAddr), HC_X(MiniDumpWriteDump), HC_X(StackWalk64))

/* ------------------------------------------------------------------ ws2_32 (startup only) */
/* A real Winsock layer (address-family/option translation, overlapped I/O on io_uring) is
 * on the roadmap; until then sockets fail cleanly so games fall back to offline mode. */
static __thread int wsa_err;
static WINAPI int hc_WSAStartup(WORD ver, void *data) { uint8_t *d = data; memset(d, 0, 408); *(WORD *)d = ver; *(WORD *)(d + 2) = 0x0202; strcpy((char *)d + 4, "Halcyon Winsock"); return 0; }
static WINAPI int hc_WSACleanup(void) { return 0; }
static WINAPI int hc_WSAGetLastError(void) { return wsa_err; }
static WINAPI void hc_WSASetLastError(int e) { wsa_err = e; }
static WINAPI uintptr_t hc_socket(int af, int type, int proto) { (void)af; (void)type; (void)proto; wsa_err = 10050; /* WSAENETDOWN */ return (uintptr_t)~0ull; }
static WINAPI uintptr_t hc_WSASocketW(int af, int t, int p, void *i, unsigned g, DWORD f) { (void)i; (void)g; (void)f; return hc_socket(af, t, p); }
static WINAPI int hc_closesocket(uintptr_t s) { (void)s; return 0; }
static WINAPI int hc_getaddrinfo(const char *n, const char *s, const void *h, void **r) { (void)n; (void)s; (void)h; *r = NULL; return 11001; /* WSAHOST_NOT_FOUND */ }
static WINAPI int hc_GetAddrInfoW(LPCWSTR n, LPCWSTR s, const void *h, void **r) { (void)n; (void)s; (void)h; *r = NULL; return 11001; }
static WINAPI void hc_freeaddrinfo(void *a) { (void)a; }
static WINAPI int hc_gethostname(char *n, int l) { snprintf(n, l, "halcyon"); return 0; }
static WINAPI USHORT hc_htons(USHORT v) { return __builtin_bswap16(v); }
static WINAPI ULONG hc_htonl(ULONG v) { return __builtin_bswap32(v); }
HC_EXPORTS("ws2_32", ws2_32,
    HC_X(WSAStartup), HC_X(WSACleanup), HC_X(WSAGetLastError), HC_X(WSASetLastError), HC_X(socket), HC_X(WSASocketW), HC_X(closesocket),
    HC_X(getaddrinfo), HC_X(GetAddrInfoW), HC_X(freeaddrinfo), { "FreeAddrInfoW", (void *)hc_freeaddrinfo }, HC_X(gethostname),
    HC_X(htons), HC_X(htonl), { "ntohs", (void *)hc_htons }, { "ntohl", (void *)hc_htonl })

/* ------------------------------------------------------------------ kernel32/advapi32/msvcrt extras DXVK imports */

static WINAPI BOOL hc_DeviceIoControl(HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov) { (void)h; (void)c; (void)i; (void)in; (void)o; (void)on; (void)ov; if (r) *r = 0; hc_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL hc_GetThreadContext(HANDLE h, CONTEXT *c)
{
    if (h == (HANDLE)(LONG_PTR)-2) { void (WINAPI *cap)(CONTEXT *) = hc_builtin_lookup("kernel32", "RtlCaptureContext"); DWORD f = c->ContextFlags; cap(c); c->ContextFlags = f; return TRUE; }
    hc_set_last_error(ERROR_NOT_SUPPORTED); return FALSE;
}
static WINAPI BOOL hc_SetThreadContext(HANDLE h, const CONTEXT *c) { (void)h; (void)c; hc_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI HANDLE hc_OpenProcess(DWORD a, BOOL i, DWORD pid) { (void)a; (void)i; if (pid == (DWORD)getpid()) return (HANDLE)(LONG_PTR)-1; hc_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
static WINAPI BOOL hc_ProcessIdToSessionId(DWORD pid, DWORD *s) { (void)pid; *s = 1; return TRUE; }
static WINAPI BOOL hc_SetProcessAffinityMask(HANDLE h, DWORD_PTR m) { (void)h; (void)m; return TRUE; }
static WINAPI BOOL hc_AllocateLocallyUniqueId(void *luid) { static uint64_t next = 0x1000; uint64_t v = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED); memcpy(luid, &v, 8); return TRUE; }
static WINAPI LONG hc_RegNotifyChangeKeyValue(HANDLE k, BOOL s, DWORD f, HANDLE e, BOOL a) { (void)k; (void)s; (void)f; (void)e; (void)a; return 0; }
static WINAPI BOOL hc_GetModuleInformation(HANDLE p, HMODULE m, void *mi, DWORD n)
{
    (void)p; (void)n; hc_module *mod = hc_find_module_by_addr(m);
    if (!mod) return FALSE;
    uint8_t *b = mi; *(void **)b = mod->base; *(DWORD *)(b + 8) = (DWORD)mod->size; *(void **)(b + 16) = mod->entry;
    return TRUE;
}
static WINAPI BOOL hc_K32EnumProcessModules(HANDLE p, HMODULE *mods, DWORD cb, DWORD *need)
{
    (void)p; DWORD n = 0;
    for (hc_module *m = hc_modules; m; m = m->next) { if ((n + 1) * 8 <= cb) mods[n] = m->base; n++; }
    *need = n * 8;
    return TRUE;
}
static WINAPI DWORD hc_K32GetModuleBaseNameW(HANDLE p, HMODULE m, LPWSTR b, DWORD n)
{
    (void)p; hc_module *mod = m ? hc_find_module_by_addr(m) : hc_main_module;
    if (!mod) return 0;
    return (DWORD)(hc_utf8_to_utf16(mod->name, -1, b, (int)n) - 1);
}
typedef struct { DWORD cb, PageFaultCount; SIZE_T PeakWorkingSetSize, WorkingSetSize, a, b, c, d, PagefileUsage, PeakPagefileUsage, PrivateUsage; } PMC;
static WINAPI BOOL hc_K32GetProcessMemoryInfo(HANDLE p, PMC *c, DWORD n)
{
    (void)p; memset((uint8_t *)c + 4, 0, n - 4);
    FILE *f = fopen("/proc/self/statm", "r"); unsigned long sz = 0, rss = 0;
    if (f) { if (fscanf(f, "%lu %lu", &sz, &rss) != 2) {} fclose(f); }
    c->WorkingSetSize = c->PeakWorkingSetSize = rss * 4096; c->PagefileUsage = c->PrivateUsage = c->PeakPagefileUsage = rss * 4096;
    return TRUE;
}
typedef unsigned (WINAPI *beginthread_fn)(void *);
static WINAPI uintptr_t hc__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    HANDLE (WINAPI *ct)(void *, SIZE_T, void *, void *, DWORD, DWORD *) = hc_builtin_lookup("kernel32", "CreateThread");
    DWORD t = 0; HANDLE h = ct(sec, stack, (void *)fn, arg, flags, &t);
    if (tid) *tid = t;
    return (uintptr_t)h;
}
static WINAPI void hc__endthreadex(unsigned code) { void (WINAPI *et)(DWORD) = hc_builtin_lookup("kernel32", "ExitThread"); et(code); }
static WINAPI uintptr_t hc__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg) { return hc__beginthreadex(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL); }
static WINAPI void hc__endthread(void) { hc__endthreadex(0); }
static WINAPI void hc__assert(const char *m, const char *f, unsigned l) { hc_log("assertion failed: %s (%s:%u)\n", m, f, l); hc_exit_process(3); }
static WINAPI void hc__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { char *a = hc_w2u(m, -1), *b = hc_w2u(f, -1); hc__assert(a, b, l); }
static WINAPI int64_t hc__filelengthi64(int fd) { struct stat st; return fstat(fd, &st) ? -1 : st.st_size; }
static WINAPI LONG hc__filelength(int fd) { return (LONG)hc__filelengthi64(fd); }
static WINAPI int hc_wcscoll(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a - *b; }
static WINAPI size_t hc_wcsxfrm(WCHAR *d, const WCHAR *s, size_t n) { size_t l = hc_wcslen(s); if (d && n) { size_t c = l < n ? l + 1 : n; memcpy(d, s, c * 2); } return l; }
static WINAPI size_t hc_wcsftime(WCHAR *d, size_t n, const WCHAR *f, const struct tm *t)
{
    char *fa = hc_w2u(f, -1), buf[1024];
    size_t r = strftime(buf, sizeof buf, fa, t); free(fa);
    if (!r || r >= n) return 0;
    return (size_t)hc_utf8_to_utf16(buf, (int)r, d, (int)n);
}
extern void *hc_builtin_lookup(const char *, const char *);
static WINAPI WCHAR hc_getwc(void *f) { WCHAR (WINAPI *g)(void *) = hc_builtin_lookup("msvcrt", "fgetwc"); return g(f); }
static WINAPI WCHAR hc_putwc(WCHAR c, void *f) { int (WINAPI *p)(WCHAR, void *) = hc_builtin_lookup("msvcrt", "fputwc"); return (WCHAR)p(c, f); }
static WINAPI WCHAR hc_ungetwc(WCHAR c, void *f) { int (WINAPI *u)(int, void *) = hc_builtin_lookup("msvcrt", "ungetc"); return u(c, f) < 0 ? 0xFFFF : c; }

HC_EXPORTS("kernel32", k32extra,
    HC_X(DeviceIoControl), HC_X(GetThreadContext), HC_X(SetThreadContext), HC_X(OpenProcess), HC_X(ProcessIdToSessionId),
    HC_X(SetProcessAffinityMask), HC_X(AllocateLocallyUniqueId), HC_X(RegNotifyChangeKeyValue), { "K32GetModuleInformation", (void *)hc_GetModuleInformation },
    { "GetModuleInformation", (void *)hc_GetModuleInformation }, HC_X(K32EnumProcessModules), { "EnumProcessModules", (void *)hc_K32EnumProcessModules },
    HC_X(K32GetModuleBaseNameW), HC_X(K32GetProcessMemoryInfo), { "GetProcessMemoryInfo", (void *)hc_K32GetProcessMemoryInfo })
HC_EXPORTS("msvcrt", crtextra,
    HC_X(_beginthreadex), HC_X(_endthreadex), HC_X(_beginthread), HC_X(_endthread), HC_X(_assert), HC_X(_wassert), HC_X(_filelengthi64),
    HC_X(_filelength), HC_X(wcscoll), HC_X(wcsxfrm), HC_X(wcsftime), HC_X(getwc), HC_X(putwc), HC_X(ungetwc))
